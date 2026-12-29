'use strict';
// recon.js -- Strictly passive client-side reconnaissance engine for oub Cookie.
// Universal module: works in MV3 Service Worker (importScripts('recon.js')) and Node.js (require).
// Zero runtime dependencies, 100% pure ASCII, strictly linear O(N) scanners, ZERO network requests.
// All detection rules are written freshly from public provider and standard format documentation
// (see docs/RECON_RULES.md for public references).
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.OubRecon = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {

  // =========================================================================
  // 0. DEFAULTS, BUDGETS & CORE UTILITIES
  // =========================================================================

  const DEFAULTS = Object.freeze({
    maxBytes: 512 * 1024,            // 512 KiB per-file scan cap
    maxMs: 120,                      // 120 ms per-file CPU cap
    totalMaxMs: 500,                 // 500 ms total report CPU cap
    maxFindingsPerFile: 500,
    maxBase64Candidates: 128,
    maxBase64TokenLen: 4096,
    maxBase64TotalBytes: 64 * 1024,
    pageLimit: 30,
    pageMaxBytes: 32 * 1024,
    maxPageLimit: 200,
  });

  const CSV_FORMULA_CHARS = '=+-@\t\r';

  function nowMs() {
    if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
      return performance.now();
    }
    return Date.now();
  }

  function clampInt(val, fallback, min, max) {
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, Math.floor(n)));
  }

  function pushUnique(arr, item) {
    if (!arr.includes(item)) arr.push(item);
  }

  function utf8ByteLength(str) {
    const s = String(str || '');
    if (typeof Buffer !== 'undefined' && typeof Buffer.byteLength === 'function') {
      return Buffer.byteLength(s, 'utf8');
    }
    let bytes = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c < 0x80) bytes += 1;
      else if (c < 0x800) bytes += 2;
      else if (c >= 0xd800 && c <= 0xdbff) { bytes += 4; i++; }
      else bytes += 3;
    }
    return bytes;
  }

  function sliceToMaxBytes(input, maxBytes) {
    const s = String(input == null ? '' : input);
    const originalChars = s.length;
    if (s.length <= maxBytes) {
      // Fast check: if purely ASCII-ish or fits within byte budget
      if (s.length * 3 <= maxBytes) {
        return { text: s, truncated: false, originalChars, scannedChars: s.length };
      }
      const bLen = utf8ByteLength(s);
      if (bLen <= maxBytes) {
        return { text: s, truncated: false, originalChars, scannedChars: s.length };
      }
    }
    // Truncate by char cap first, then trim if multibyte pushes past maxBytes
    let cut = Math.min(s.length, maxBytes);
    let text = s.slice(0, cut);
    let bLen = utf8ByteLength(text);
    while (bLen > maxBytes && cut > 0) {
      const ratio = maxBytes / bLen;
      cut = Math.max(0, Math.floor(cut * ratio) - 4);
      text = s.slice(0, cut);
      bLen = utf8ByteLength(text);
    }
    return { text, truncated: true, originalChars, scannedChars: text.length };
  }

  function buildLineStarts(text) {
    const starts = [0];
    let pos = 0;
    while (pos < text.length) {
      const idx = text.indexOf('\n', pos);
      if (idx < 0) break;
      starts.push(idx + 1);
      pos = idx + 1;
    }
    return starts;
  }

  function offsetToLineCol(lineStarts, offset) {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      if (lineStarts[mid] <= offset) {
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    const lineIdx = Math.max(0, hi);
    return {
      line: lineIdx + 1,
      col: offset - lineStarts[lineIdx] + 1,
    };
  }

  function formatSource(filename, line, col) {
    const fn = String(filename || '<inline>');
    return fn + ':' + line + ':' + col;
  }

  // Pure-JS 64-bit FNV-1a (two 32-bit lanes) for deterministic non-reversible finding IDs.
  function hashId64(input) {
    const s = String(input || '');
    let h1 = 0x811c9dc5;
    let h2 = 0x01000193;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      h1 ^= c;
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= (c + ((i & 0xff) << 1));
      h2 = Math.imul(h2, 0x85ebca6b);
    }
    const p1 = (h1 >>> 0).toString(16).padStart(8, '0');
    const p2 = (h2 >>> 0).toString(16).padStart(8, '0');
    return p1 + p2.slice(0, 4);
  }

  function shannonEntropy(str) {
    const s = String(str || '');
    const len = s.length;
    if (len === 0) return 0;
    const freq = Object.create(null);
    for (let i = 0; i < len; i++) {
      const ch = s.charCodeAt(i);
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let ent = 0;
    for (const k in freq) {
      const p = freq[k] / len;
      ent -= p * Math.log2(p);
    }
    return ent;
  }

  function safePrefix(raw) {
    const s = String(raw || '');
    let out = '';
    for (let i = 0; i < s.length && out.length < 4; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0x20 && c <= 0x7e) out += s[i];
      else out += '?';
    }
    return out;
  }

  // Pure-JS Base64 / Base64URL decoder (works identically in MV3 Service Worker and Node).
  const B64_LOOKUP = new Int8Array(128).fill(-1);
  (function initB64Lookup() {
    const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    for (let i = 0; i < alpha.length; i++) B64_LOOKUP[alpha.charCodeAt(i)] = i;
    B64_LOOKUP[45] = 62; // '-' -> '+'
    B64_LOOKUP[95] = 63; // '_' -> '/'
  })();

  function decodeBase64ToBytes(input) {
    let s = String(input || '');
    let end = s.length;
    while (end > 0 && s.charCodeAt(end - 1) === 61) end--; // strip '='
    const rem = end & 3;
    if (rem === 1) return null;
    const outLen = ((end >> 2) * 3) + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
    const out = new Uint8Array(outLen);
    let o = 0;
    let i = 0;
    const fullEnd = end - rem;
    while (i < fullEnd) {
      const c0 = s.charCodeAt(i++);
      const c1 = s.charCodeAt(i++);
      const c2 = s.charCodeAt(i++);
      const c3 = s.charCodeAt(i++);
      if ((c0 | c1 | c2 | c3) >= 128) return null;
      const v0 = B64_LOOKUP[c0];
      const v1 = B64_LOOKUP[c1];
      const v2 = B64_LOOKUP[c2];
      const v3 = B64_LOOKUP[c3];
      if ((v0 | v1 | v2 | v3) < 0) return null;
      const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
      out[o++] = (triple >>> 16) & 0xff;
      out[o++] = (triple >>> 8) & 0xff;
      out[o++] = triple & 0xff;
    }
    if (rem === 2) {
      const c0 = s.charCodeAt(i++);
      const c1 = s.charCodeAt(i++);
      if ((c0 | c1) >= 128) return null;
      const v0 = B64_LOOKUP[c0];
      const v1 = B64_LOOKUP[c1];
      if ((v0 | v1) < 0) return null;
      out[o++] = ((v0 << 2) | (v1 >>> 4)) & 0xff;
    } else if (rem === 3) {
      const c0 = s.charCodeAt(i++);
      const c1 = s.charCodeAt(i++);
      const c2 = s.charCodeAt(i++);
      if ((c0 | c1 | c2) >= 128) return null;
      const v0 = B64_LOOKUP[c0];
      const v1 = B64_LOOKUP[c1];
      const v2 = B64_LOOKUP[c2];
      if ((v0 | v1 | v2) < 0) return null;
      out[o++] = ((v0 << 2) | (v1 >>> 4)) & 0xff;
      out[o++] = (((v1 & 0x0f) << 4) | (v2 >>> 2)) & 0xff;
    }
    return out;
  }

  function decodeBase64Ascii(input) {
    const bytes = decodeBase64ToBytes(input);
    if (!bytes || bytes.length === 0) return null;
    // Reject known binary headers: PNG, JPEG, GIF, WOFF, WOFF2, PDF, ZIP, GZIP, ELF
    if (bytes.length >= 4) {
      if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return null; // PNG
      if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return null; // JPEG
      if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) return null; // GIF
      if (bytes[0] === 0x77 && bytes[1] === 0x4f && bytes[2] === 0x46 && (bytes[3] === 0x46 || bytes[3] === 0x32)) return null; // WOFF/2
      if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) return null; // PDF
      if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) return null; // ZIP
      if (bytes[0] === 0x1f && bytes[1] === 0x8b) return null; // GZIP
    }
    let printable = 0;
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b === 0) return null; // NUL byte -> binary
      if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
        printable++;
        out += String.fromCharCode(b);
      } else {
        return null; // Non-ASCII binary
      }
    }
    if (printable / bytes.length < 0.98) return null;
    return out;
  }

  function isAlphaNum(code) {
    return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
  }

  function isIdentChar(code) {
    return isAlphaNum(code) || code === 95; // _
  }

  function isTokenChar(code) {
    return isAlphaNum(code) || code === 95 || code === 45; // _ -
  }

  function isB64UrlChar(code) {
    return isAlphaNum(code) || code === 45 || code === 95;
  }

  function isB64Char(code) {
    return isAlphaNum(code) || code === 43 || code === 47 || code === 61 || code === 45 || code === 95;
  }

  function isHexStr(s) {
    if (!s || s.length === 0) return false;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
      if (!ok) return false;
    }
    return true;
  }

  function charClasses(s) {
    let upper = 0;
    let lower = 0;
    let digit = 0;
    let symbol = 0;
    const uniq = new Set();
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      uniq.add(c);
      if (c >= 65 && c <= 90) upper++;
      else if (c >= 97 && c <= 122) lower++;
      else if (c >= 48 && c <= 57) digit++;
      else symbol++;
    }
    const classes = (upper > 0 ? 1 : 0) + (lower > 0 ? 1 : 0) + (digit > 0 ? 1 : 0) + (symbol > 0 ? 1 : 0);
    return { upper, lower, digit, symbol, classes, unique: uniq.size };
  }

  // =========================================================================
  // 1. SECRETS & PUBLIC-BY-DESIGN SCANNER
  // =========================================================================

  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const SRI_HASH_RE = /^(?:sha256|sha384|sha512)-[A-Za-z0-9+/=]{32,128}$/i;
  const HEX_HASH_LENGTHS = new Set([32, 40, 64, 96, 128]);

  const PLACEHOLDER_EXACT_LOWER = new Set([
    'akiaiosfodnn7example',
    'akia44qh8dhbexample',
    'akiai44qh8dhbexample',
    'wjalrxutnfemi/k7mdeng/bpxrficyexamplekey',
    'je7mtgbclwbf/2zp9utk/h3yco8nvbexamplekey',
    'changeme',
    'password',
    'password123',
    'secret',
    'your_api_key',
    'your-api-key',
    'your_secret_key',
    'your-secret-key',
    'your_token_here',
    'replace_me',
    'insert_key_here',
    'example_secret',
    'dummy_secret',
    'test_secret',
  ]);

  const PLACEHOLDER_SUBSTRINGS = [
    'example',
    'placeholder',
    'changeme',
    'change_me',
    'change-me',
    'replace_me',
    'replace-me',
    'replaceme',
    'replace_with',
    'replace-with',
    'your_api',
    'your-api',
    'your_key',
    'your-key',
    'your_secret',
    'your-secret',
    'your_token',
    'your-token',
    'your_password',
    'your-password',
    'yourkey',
    'yoursecret',
    'yourtoken',
    'insert_here',
    'insert-here',
    'put_your',
    'enter_your',
    'redacted',
    'not_a_real',
    'notareal',
    'not_real',
    'dummy',
    'fakekey',
    'fakesecret',
    'faketoken',
    'fake_key',
    'fake_secret',
    'fake_token',
    'samplekey',
    'samplesecret',
    'sampletoken',
    'sample_key',
    'sample_secret',
    'sample_token',
    'testkey',
    'testsecret',
    'testtoken',
    'test_key',
    'test_secret',
    'test_token',
    'mock_key',
    'mock_secret',
    'mock_token',
    'deadbeef',
    'cafebabe',
    '0123456789',
    '1234567890',
    '9876543210',
    'abcdefghij',
    'qwertyuiop',
    'asdfghjkl',
    'xxxxxxxx',
    'yyyyyyyy',
    'zzzzzzzz',
    '00000000',
    '11111111',
    'aaaaaaaa',
  ];

  function hasRepeatedRun(s, minRun) {
    let run = 1;
    for (let i = 1; i < s.length; i++) {
      if (s.charCodeAt(i) === s.charCodeAt(i - 1)) {
        run++;
        if (run >= minRun) return true;
      } else {
        run = 1;
      }
    }
    return false;
  }

  function hasShortPeriodicRepeat(s) {
    const len = s.length;
    if (len < 12) return false;
    const low = s.toLowerCase();
    for (let period = 1; period <= 4; period++) {
      let matchCount = 0;
      for (let i = period; i < len; i++) {
        if (low.charCodeAt(i) === low.charCodeAt(i % period)) matchCount++;
      }
      if (matchCount / (len - period) >= 0.85) return true;
    }
    return false;
  }

  function isPlaceholderValue(val, bodyPart) {
    const raw = String(val || '');
    const body = String(bodyPart != null ? bodyPart : raw);
    const low = raw.toLowerCase();
    const bodyLow = body.toLowerCase();
    if (!body || body.length < 6) return true;
    if (PLACEHOLDER_EXACT_LOWER.has(low) || PLACEHOLDER_EXACT_LOWER.has(bodyLow)) return true;
    for (let i = 0; i < PLACEHOLDER_SUBSTRINGS.length; i++) {
      if (bodyLow.includes(PLACEHOLDER_SUBSTRINGS[i])) return true;
    }
    if (low.includes('example') || low.includes('placeholder') || low.includes('changeme') || low.includes('redacted') || low.includes('dummy')) {
      return true;
    }
    if (/^(?:test|fake|demo|mock|sample|example|dummy|your|replace|change|insert|todo|fixme|xxx|yyy|zzz)/i.test(body)) {
      return true;
    }
    if (/(?:example|placeholder|changeme|dummy|fake|test|sample|xxx|0000)$/i.test(body)) {
      return true;
    }
    if (hasRepeatedRun(body, 6)) return true;
    if (hasShortPeriodicRepeat(body)) return true;
    const stats = charClasses(body);
    if (body.length >= 16 && stats.unique <= 5) return true;
    if (body.length >= 20 && stats.unique / body.length < 0.22) return true;
    // Template placeholder syntax
    if (raw.includes('${') || raw.includes('{{') || (raw.includes('<') && raw.includes('>'))) return true;
    return false;
  }

  function isSvgOrCssValue(val) {
    const s = String(val || '').trim();
    if (/^[MmLlHhVvCcSsQqTtAaZz][0-9.,\s+-]{8,}/.test(s)) return true;
    if (/^(?:rgb|rgba|hsl|hsla|calc|var|url|linear-gradient|radial-gradient|translate|scale|rotate|matrix)\(/i.test(s)) return true;
    if (/^data:[a-z0-9.+-]+\/[a-z0-9.+-]+/i.test(s)) return true;
    return false;
  }

  function isCodeOrPathLike(val) {
    const s = String(val || '');
    if (/^(?:https?|wss?|ftp|file|mailto|tel|data):\/\//i.test(s)) return true;
    if (/^data:[a-z0-9.+-]+\/[a-z0-9.+-]+/i.test(s)) return true;
    if (s.startsWith('/') || s.startsWith('./') || s.startsWith('../')) return true;
    if (/\.(?:js|mjs|cjs|ts|tsx|jsx|css|scss|less|html|htm|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|otf|mp4|mp3|json|xml|map|md)$/i.test(s)) {
      return true;
    }
    // Check multiple path slashes
    let slashCount = 0;
    for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 47) slashCount++;
    if (slashCount >= 3 && /\/[a-z]{2,}\//i.test(s)) return true;
    if (/[;{}()\[\]\s<>]/.test(s)) return true;
    return false;
  }

  function isIdentifierLike(val) {
    const s = String(val || '');
    const stats = charClasses(s);
    // Pure lowercase or uppercase snake/kebab words (no digits)
    if (stats.digit === 0) {
      if (/^[a-z]+(?:[_-][a-z]+){1,12}$/.test(s)) return true;
      if (/^[A-Z]+(?:[_-][A-Z]+){1,12}$/.test(s)) return true;
      // camelCase or PascalCase identifier (e.g. handleUserAuthenticationFlow)
      if (/^[a-z]{2,18}(?:[A-Z][a-z]{2,18}){2,10}$/.test(s)) return true;
      if (/^[A-Z][a-z]{2,18}(?:[A-Z][a-z]{2,18}){2,10}$/.test(s)) return true;
      // Dot-separated property path
      if (/^[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*){2,10}$/.test(s)) return true;
    }
    return false;
  }

  // Span tracker to avoid double-reporting overlapping matches (O(1) fast-path when disjoint)
  function createSpanTracker() {
    const spans = [];
    let minStart = Infinity;
    let maxEnd = -1;
    return {
      add(start, end) {
        spans.push([start, end]);
        if (start < minStart) minStart = start;
        if (end > maxEnd) maxEnd = end;
      },
      overlaps(start, end) {
        if (spans.length === 0 || end <= minStart || start >= maxEnd) return false;
        for (let i = 0; i < spans.length; i++) {
          const sp = spans[i];
          if (start < sp[1] && end > sp[0]) return true;
        }
        return false;
      },
    };
  }

  const JWT_AUTH_CLAIMS = new Set([
    'sub', 'iss', 'aud', 'exp', 'iat', 'nbf', 'jti',
    'role', 'roles', 'scope', 'scopes', 'permissions', 'perms',
    'email', 'user', 'userid', 'user_id', 'uid', 'account', 'account_id',
    'tenant', 'tenant_id', 'org', 'org_id', 'admin', 'is_admin', 'isadmin',
    'azp', 'sid', 'session', 'session_id', 'client_id', 'auth_time', 'groups',
  ]);

  const FIREBASE_CONTEXT_RE = /\b(?:firebase|firebaseConfig|initializeApp|authDomain|firebaseapp\.com|storageBucket|messagingSenderId|measurementId|appspot\.com)\b/i;
  const RECAPTCHA_SITE_CONTEXT_RE = /(?:site[_-]?key|sitekey|data-sitekey|recaptcha|grecaptcha|captcha[_-]?site|render=)/i;
  const RECAPTCHA_SECRET_CONTEXT_RE = /(?:(?:recaptcha|captcha)[_-]?secret|secret[_-]?key|secretKey|private[_-]?key)/i;
  const AWS_SECRET_CONTEXT_RE = /\b(?:aws[_-]?secret[_-]?(?:access[_-]?)?key|secret[_-]?access[_-]?key|awsSecretAccessKey|awsSecretKey|secretAccessKey|AWS_SECRET)\b/i;
  const TWILIO_CONTEXT_RE = /\b(?:twilio[_-]?(?:auth[_-]?)?token|twilioAuthToken|twilio[_-]?secret|twilioSecret|TWILIO_AUTH_TOKEN)\b/i;

  // Generic secret assignment key patterns (bounded, linear; supports snake_case, kebab-case, and camelCase compounds)
  const GENERIC_KEY_ALLOW_RE = /(?:api[_-]?key|apikey|api[_-]?secret|apisecret|api[_-]?token|apitoken|secret[_-]?key|secretkey|client[_-]?secret|clientsecret|access[_-]?token|accesstoken|auth[_-]?token|authtoken|bearer[_-]?token|bearertoken|refresh[_-]?token|refreshtoken|session[_-]?secret|sessionsecret|session[_-]?token|sessiontoken|signing[_-]?secret|signingsecret|signing[_-]?key|signingkey|webhook[_-]?secret|webhooksecret|encryption[_-]?key|encryptionkey|master[_-]?key|masterkey|private[_-]?key|privatekey|private[_-]?token|privatetoken|app[_-]?secret|appsecret|consumer[_-]?secret|consumersecret|service[_-]?key|servicekey|service[_-]?secret|service[_-]?token|hmac[_-]?secret|hmac[_-]?key|jwt[_-]?secret|jwtsecret|cookie[_-]?secret|db[_-]?pass(?:word)?|database[_-]?pass(?:word)?|x-api-key|x-auth-token|x-access-token|x-secret|x-admin-token|auth[_-]?secret|internal[_-]?token|internal[_-]?key|admin[_-]?token|admin[_-]?secret|admin[_-]?key|bot[_-]?token|oauth[_-]?secret|oauth[_-]?token|secret|password|passwd|credential)/i;

  const GENERIC_KEY_DENY_RE = /(?:public|publishable|site[_-]?key|sitekey|recaptcha|captcha|firebase|mapbox|placeholder|example|sample|dummy|mock|label|hint|error|message|msg|title|desc|description|url|uri|endpoint|path|route|hash|digest|checksum|sha1|sha256|sha384|sha512|md5|integrity|etag|fingerprint|commit|revision|uuid|guid|schema|type|param|field|input|nonce|salt|pattern|regex|prefix|suffix|length|len|min|max|count|timeout|ttl|expiry|expires|enabled|disabled|required|optional|visible|hidden|class|style|color|icon|svg|css|font|image|img|format|version|ver|mode|env|host|port|region|zone|bucket|name$)/i;

  // Strictly linear regexes for structured providers
  const PROVIDER_RULES = [
    // Public-by-design rules (stage 1)
    {
      stage: 1,
      type: 'stripe-publishable-key',
      classification: 'public-by-design',
      confidence: 'high',
      hint: 'pk_',
      re: /\bpk_(?:live|test)_[A-Za-z0-9]{20,99}\b/g,
      validate(match) {
        const body = match.slice(8);
        return !isPlaceholderValue(match, body);
      },
    },
    {
      stage: 1,
      type: 'mapbox-public-token',
      classification: 'public-by-design',
      confidence: 'high',
      hint: 'pk.eyJ',
      re: /\bpk\.eyJ[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{16,128}(?=$|[^A-Za-z0-9_-])/g,
      validate(match) {
        const dot2 = match.indexOf('.', 3);
        if (dot2 < 0) return false;
        const payloadB64 = match.slice(3, dot2);
        const sig = match.slice(dot2 + 1);
        if (isPlaceholderValue(match, sig)) return false;
        const decoded = decodeBase64Ascii(payloadB64);
        if (!decoded || !decoded.startsWith('{')) return false;
        try {
          const obj = JSON.parse(decoded);
          return Boolean(obj && typeof obj === 'object');
        } catch {
          return false;
        }
      },
    },
    {
      stage: 1,
      type: 'firebase-web-api-key',
      classification: 'public-by-design',
      confidence: 'high',
      hint: 'AIza',
      re: /\bAIza[0-9A-Za-z_-]{35}(?=$|[^A-Za-z0-9_-])/g,
      validate(match, idx, text, extCtx) {
        if (isPlaceholderValue(match, match.slice(4))) return false;
        const winStart = Math.max(0, idx - 350);
        const winEnd = Math.min(text.length, idx + match.length + 350);
        const win = (extCtx || '') + '\n' + text.slice(winStart, winEnd);
        return FIREBASE_CONTEXT_RE.test(win);
      },
    },
    {
      stage: 1,
      type: 'recaptcha-site-key',
      classification: 'public-by-design',
      confidence: 'high',
      hint: '6L',
      re: /(?:^|[^A-Za-z0-9_-])(6L[A-Za-z0-9_-]{28,64})(?=$|[^A-Za-z0-9_-])/g,
      captureGroup: 1,
      validate(match, idx, text, extCtx) {
        const body = match.slice(2);
        const low = body.toLowerCase();
        // Note: Google reCAPTCHA keys encode a protobuf header that commonly contains 'AAAAA'/'AAAAAA' zero bytes.
        if (low.includes('example') || low.includes('placeholder') || low.includes('your_') ||
            low.includes('dummy') || low.includes('fake') || low.includes('xxxx') || low.includes('000000')) {
          return false;
        }
        if (charClasses(body).unique < 8) return false;
        const winStart = Math.max(0, idx - 220);
        const winEnd = Math.min(text.length, idx + match.length + 160);
        const before = (extCtx || '') + '\n' + text.slice(winStart, idx);
        const win = before + text.slice(idx, winEnd);
        const immediateBefore = text.slice(Math.max(0, idx - 48), idx);
        if (RECAPTCHA_SECRET_CONTEXT_RE.test(immediateBefore) && !/(?:site[_-]?key|sitekey)/i.test(immediateBefore)) {
          return false;
        }
        return RECAPTCHA_SITE_CONTEXT_RE.test(win);
      },
    },

    // Stage 2: Structured high-specificity secrets
    {
      stage: 2,
      type: 'aws-access-key',
      classification: 'secret',
      confidence: 'high',
      hint: 'AKIA',
      re: /\bAKIA[0-9A-Z]{16}\b/g,
      validate(match) {
        return !isPlaceholderValue(match, match.slice(4));
      },
    },
    {
      stage: 2,
      type: 'aws-access-key',
      classification: 'secret',
      confidence: 'high',
      hint: 'ASIA',
      re: /\bASIA[0-9A-Z]{16}\b/g,
      validate(match) {
        return !isPlaceholderValue(match, match.slice(4));
      },
    },
    {
      stage: 2,
      type: 'github-token',
      classification: 'secret',
      confidence: 'high',
      hint: 'gh',
      re: /\bgh[pousr]_[A-Za-z0-9]{36,80}\b/g,
      validate(match) {
        const body = match.slice(4);
        if (isPlaceholderValue(match, body)) return false;
        return shannonEntropy(body) >= 3.2;
      },
    },
    {
      stage: 2,
      type: 'github-token',
      classification: 'secret',
      confidence: 'high',
      hint: 'github_pat_',
      re: /\bgithub_pat_[A-Za-z0-9]{18,30}_[A-Za-z0-9]{40,70}\b/g,
      validate(match) {
        const body = match.slice(11);
        if (isPlaceholderValue(match, body)) return false;
        return shannonEntropy(body) >= 3.4;
      },
    },
    {
      stage: 2,
      type: 'stripe-secret-key',
      classification: 'secret',
      confidence: 'high',
      hint: '_live_',
      re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,99}\b/g,
      validate(match) {
        const body = match.slice(8);
        if (isPlaceholderValue(match, body)) return false;
        return shannonEntropy(body) >= 3.2;
      },
    },
    {
      stage: 2,
      type: 'stripe-secret-key',
      classification: 'secret',
      confidence: 'high',
      hint: 'whsec_',
      re: /\bwhsec_[A-Za-z0-9]{24,99}\b/g,
      validate(match) {
        const body = match.slice(6);
        if (isPlaceholderValue(match, body)) return false;
        return shannonEntropy(body) >= 3.2;
      },
    },
    {
      stage: 2,
      type: 'slack-token',
      classification: 'secret',
      confidence: 'high',
      hint: 'xox',
      re: /\bxox[bp]-[0-9]{8,14}-[0-9]{8,14}(?:-[0-9]{8,14})?-[A-Za-z0-9]{16,40}\b/g,
      validate(match) {
        const lastDash = match.lastIndexOf('-');
        const body = match.slice(lastDash + 1);
        return !isPlaceholderValue(match, body) && shannonEntropy(body) >= 3.0;
      },
    },
    {
      stage: 2,
      type: 'slack-token',
      classification: 'secret',
      confidence: 'high',
      hint: 'xapp-',
      re: /\bxapp-[0-9]-[A-Z0-9]{6,16}-[0-9]{8,16}-[A-Za-z0-9]{24,72}\b/g,
      validate(match) {
        const lastDash = match.lastIndexOf('-');
        const body = match.slice(lastDash + 1);
        return !isPlaceholderValue(match, body) && shannonEntropy(body) >= 3.0;
      },
    },
    {
      stage: 2,
      type: 'slack-webhook',
      classification: 'secret',
      confidence: 'high',
      hint: 'hooks.slack',
      re: /https:\/\/hooks\.slack(?:-gov)?\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{20,36}\b/g,
      validate(match) {
        const tail = match.slice(match.lastIndexOf('/') + 1);
        return !isPlaceholderValue(match, tail) && shannonEntropy(tail) >= 3.0;
      },
    },
    {
      stage: 2,
      type: 'sendgrid-key',
      classification: 'secret',
      confidence: 'high',
      hint: 'SG.',
      re: /\bSG\.[A-Za-z0-9_-]{20,24}\.[A-Za-z0-9_-]{40,48}(?=$|[^A-Za-z0-9_-])/g,
      validate(match) {
        const body = match.slice(3);
        return !isPlaceholderValue(match, body) && shannonEntropy(body) >= 3.5;
      },
    },
    {
      stage: 2,
      type: 'anthropic-key',
      classification: 'secret',
      confidence: 'high',
      hint: 'sk-ant-',
      re: /\bsk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{40,140}(?=$|[^A-Za-z0-9_-])/g,
      validate(match) {
        const body = match.slice(7);
        return !isPlaceholderValue(match, body) && shannonEntropy(body) >= 3.5;
      },
    },
    {
      stage: 2,
      type: 'openai-key',
      classification: 'secret',
      confidence: 'high',
      hint: 'sk-',
      re: /\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{36,180}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|[A-Za-z0-9]{48})(?=$|[^A-Za-z0-9_-])/g,
      validate(match) {
        if (match.startsWith('sk-ant-')) return false;
        const body = match.slice(3);
        if (isPlaceholderValue(match, body)) return false;
        const st = charClasses(body);
        return st.classes >= 2 && shannonEntropy(body) >= 3.5;
      },
    },
    {
      stage: 2,
      type: 'npm-token',
      classification: 'secret',
      confidence: 'high',
      hint: 'npm_',
      re: /\bnpm_[A-Za-z0-9]{36}\b/g,
      validate(match) {
        const body = match.slice(4);
        return !isPlaceholderValue(match, body) && shannonEntropy(body) >= 3.3;
      },
    },
    {
      stage: 2,
      type: 'pypi-token',
      classification: 'secret',
      confidence: 'high',
      hint: 'pypi-',
      re: /\bpypi-AgE[A-Za-z0-9_-]{40,250}(?=$|[^A-Za-z0-9_-])/g,
      validate(match) {
        const body = match.slice(5);
        return !isPlaceholderValue(match, body) && shannonEntropy(body) >= 3.5;
      },
    },
    {
      stage: 2,
      type: 'discord-webhook',
      classification: 'secret',
      confidence: 'high',
      hint: '/api/webhooks/',
      re: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[0-9]{17,20}\/[A-Za-z0-9_-]{60,72}(?=$|[^A-Za-z0-9_-])/g,
      validate(match) {
        const tail = match.slice(match.lastIndexOf('/') + 1);
        return !isPlaceholderValue(match, tail) && shannonEntropy(tail) >= 3.5;
      },
    },
    {
      stage: 2,
      type: 'discord-token',
      classification: 'secret',
      confidence: 'high',
      hint: '.',
      re: /\b[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}(?=$|[^A-Za-z0-9_-])/g,
      validate(match) {
        const parts = match.split('.');
        if (parts.length !== 3) return false;
        const idText = decodeBase64Ascii(parts[0]);
        if (!idText || !/^[0-9]{17,21}$/.test(idText)) return false;
        if (isPlaceholderValue(match, parts[2])) return false;
        return shannonEntropy(parts[2]) >= 3.4;
      },
    },
    {
      stage: 2,
      type: 'telegram-bot-token',
      classification: 'secret',
      confidence: 'high',
      hint: ':AA',
      // Official Telegram Bot API URLs use https://api.telegram.org/bot<token>/METHOD (no boundary before digits after 'bot')
      re: /(?:^|[^0-9A-Za-z_]|(?<=\bbot))([0-9]{7,12}:AA[A-Za-z0-9_-]{32,35})(?=$|[^A-Za-z0-9_-])/g,
      captureGroup: 1,
      validate(match) {
        const body = match.slice(match.indexOf(':') + 1);
        if (isPlaceholderValue(match, body)) return false;
        const st = charClasses(body);
        return st.classes >= 2 && shannonEntropy(body) >= 3.5;
      },
    },
    {
      stage: 2,
      type: 'twilio-key',
      classification: 'secret',
      confidence: 'high',
      hint: 'SK',
      re: /\bSK[0-9a-f]{32}\b/g,
      validate(match) {
        const body = match.slice(2);
        if (isPlaceholderValue(match, body)) return false;
        return shannonEntropy(body) >= 3.0;
      },
    },
    {
      stage: 2,
      type: 'db-connection-uri',
      classification: 'secret',
      confidence: 'high',
      hint: '://',
      re: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|rediss?|mysql|mariadb|amqps?):\/\/([^:@/\s'"`<>]{0,64}):([^@/\s'"`<>]{6,128})@([A-Za-z0-9._-]{2,128})(?::[0-9]{1,5})?(?:\/[^\s'"`<>]{0,256})?/g,
      validate(match, idx, text, extCtx, execMatch) {
        const pass = execMatch[2] || '';
        const host = (execMatch[3] || '').toLowerCase();
        if (!pass || pass.length < 6) return false;
        if (isPlaceholderValue(pass, pass)) return false;
        if (/^(?:password|passwd|secret|admin|root|postgres|mongodb|redis|mysql|user|guest|default|dev|local|test)$/i.test(pass)) {
          return false;
        }
        if ((host === 'localhost' || host === '127.0.0.1') && shannonEntropy(pass) < 3.0) {
          return false;
        }
        return shannonEntropy(pass) >= 2.6;
      },
    },
  ];

  // Linear PEM Private Key scanner (handles real \n and escaped \n in JS strings)
  function scanPemPrivateKeys(text, deadline, onMatch) {
    let pos = 0;
    const marker = '-----BEGIN ';
    while (pos < text.length) {
      if (nowMs() >= deadline) return true;
      const idx = text.indexOf(marker, pos);
      if (idx < 0) break;
      const hdrEnd = text.indexOf('-----', idx + marker.length);
      if (hdrEnd < 0 || hdrEnd - idx > 64) {
        pos = idx + marker.length;
        continue;
      }
      const label = text.slice(idx + marker.length, hdrEnd);
      // Strictly PRIVATE KEY blocks ONLY (never CERTIFICATE or PUBLIC KEY!)
      if (!/^(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY$/.test(label) && label !== 'PGP PRIVATE KEY BLOCK') {
        pos = hdrEnd + 5;
        continue;
      }
      const bodyStart = hdrEnd + 5;
      const endMarker = '-----END ' + label + '-----';
      const searchLimit = Math.min(text.length, bodyStart + 8192);
      const endIdx = text.indexOf(endMarker, bodyStart);
      let blockEnd;
      let rawBody;
      if (endIdx >= 0 && endIdx <= searchLimit) {
        blockEnd = endIdx + endMarker.length;
        rawBody = text.slice(bodyStart, endIdx);
      } else {
        // Unclosed PEM private key header + base64 body
        let scanEnd = bodyStart;
        const maxScan = Math.min(text.length, bodyStart + 512);
        while (scanEnd < maxScan) {
          const ch = text.charCodeAt(scanEnd);
          if (isB64Char(ch) || ch === 10 || ch === 13 || ch === 32 || (ch === 92 && text.charCodeAt(scanEnd + 1) === 110)) {
            if (ch === 92) scanEnd += 2;
            else scanEnd++;
          } else {
            break;
          }
        }
        blockEnd = scanEnd;
        rawBody = text.slice(bodyStart, scanEnd);
      }
      // Strip newlines and literal \n from body to verify payload exists.
      // Note: Do NOT reject runs of 'A' (0x00 bytes in ASN.1 / OpenSSH headers naturally encode as 'AAAAAA').
      const cleanBody = rawBody.replace(/\\r|\\n|\r|\n|\s/g, '');
      const bodyLow = cleanBody.toLowerCase();
      const isPemPlaceholder = bodyLow.includes('example') || bodyLow.includes('placeholder') ||
        bodyLow.includes('redacted') || bodyLow.includes('your_private') || bodyLow.includes('dummy') ||
        bodyLow.includes('fakekey') || bodyLow.includes('xxxx') || cleanBody.includes('...');
      if (cleanBody.length >= 32 && !isPemPlaceholder) {
        // Verify mostly base64 chars and genuine entropy/diversity
        let b64Count = 0;
        for (let i = 0; i < cleanBody.length; i++) {
          if (isB64Char(cleanBody.charCodeAt(i))) b64Count++;
        }
        const st = charClasses(cleanBody.slice(0, 128));
        if (b64Count / cleanBody.length >= 0.90 && st.unique >= 10 && shannonEntropy(cleanBody.slice(0, 128)) >= 3.2) {
          onMatch(idx, blockEnd, text.slice(idx, blockEnd));
        }
      }
      pos = Math.max(blockEnd, hdrEnd + 5);
    }
    return false;
  }

  // Linear O(N) JWT scanner (auth claims validation, excludes Mapbox pk.eyJ and jwt.io example)
  function scanJwtTokens(text, deadline, spans, onMatch) {
    if (!text.includes('eyJ') || !text.includes('.')) return false;
    let pos = 0;
    while (pos < text.length) {
      if (nowMs() >= deadline) return true;
      const idx = text.indexOf('eyJ', pos);
      if (idx < 0) break;
      // Skip Mapbox pk.eyJ (public-by-design)
      if (idx >= 3 && text.slice(idx - 3, idx) === 'pk.') {
        pos = idx + 3;
        continue;
      }
      let i = idx + 3;
      const hMax = Math.min(text.length, idx + 2048);
      while (i < hMax && isB64UrlChar(text.charCodeAt(i))) i++;
      if (i - idx < 8 || i >= text.length || text.charCodeAt(i) !== 46) {
        pos = Math.max(i, idx + 3);
        continue;
      }
      const pStart = i + 1;
      let j = pStart;
      const pMax = Math.min(text.length, pStart + 4096);
      while (j < pMax && isB64UrlChar(text.charCodeAt(j))) j++;
      if (j - pStart < 8 || j >= text.length || text.charCodeAt(j) !== 46) {
        pos = Math.max(j, pStart);
        continue;
      }
      const sStart = j + 1;
      let k = sStart;
      const sMax = Math.min(text.length, sStart + 2048);
      while (k < sMax && isB64UrlChar(text.charCodeAt(k))) k++;
      const sigLen = k - sStart;
      pos = Math.max(k, sStart);

      if (sigLen < 16) continue;
      if (spans.overlaps(idx, k)) continue;

      const headerStr = decodeBase64Ascii(text.slice(idx, i));
      const payloadStr = decodeBase64Ascii(text.slice(pStart, j));
      if (!headerStr || !payloadStr || !headerStr.startsWith('{') || !payloadStr.startsWith('{')) continue;

      let headerObj;
      let payloadObj;
      try {
        headerObj = JSON.parse(headerStr);
        payloadObj = JSON.parse(payloadStr);
      } catch {
        continue;
      }
      if (!headerObj || typeof headerObj !== 'object' || !payloadObj || typeof payloadObj !== 'object') continue;
      if (typeof headerObj.alg !== 'string' || headerObj.alg.length < 2) continue;

      // Reject canonical jwt.io documentation example
      if (payloadObj.sub === '1234567890' && payloadObj.name === 'John Doe') continue;
      const sig = text.slice(sStart, k);
      if (isPlaceholderValue(sig, sig)) continue;
      if (shannonEntropy(sig) < 3.4) continue;

      // Require at least one auth/session claim
      const payloadKeys = Object.keys(payloadObj);
      let hasAuthClaim = false;
      for (let pi = 0; pi < payloadKeys.length; pi++) {
        if (JWT_AUTH_CLAIMS.has(payloadKeys[pi].toLowerCase())) {
          hasAuthClaim = true;
          break;
        }
      }
      if (!hasAuthClaim) continue;

      onMatch(idx, k, text.slice(idx, k));
    }
    return false;
  }

  // Stage 3: Context-dependent provider secrets (AWS secret access key, Twilio 32-hex auth token)
  function scanContextualProviderSecrets(text, deadline, spans, extCtx, onMatch) {
    // 3a. AWS Secret Access Key: 40-char [A-Za-z0-9/+=] near AWS secret context or AKIA/ASIA
    const hasAwsHint = AWS_SECRET_CONTEXT_RE.test(extCtx || '') || AWS_SECRET_CONTEXT_RE.test(text) ||
      text.includes('AKIA') || text.includes('ASIA');
    if (hasAwsHint) {
      const re40 = /(?:^|[^A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})(?=$|[^A-Za-z0-9/+=])/g;
      let m;
      let iter = 0;
      while ((m = re40.exec(text)) !== null) {
        if ((++iter & 63) === 0 && nowMs() >= deadline) return true;
        const val = m[1];
        const valIdx = m.index + (m[0].length - val.length);
        const valEnd = valIdx + val.length;
        if (spans.overlaps(valIdx, valEnd)) continue;
        if (isHexStr(val)) continue; // 40 hex chars = SHA-1 hash
        if (isPlaceholderValue(val, val)) continue;
        if (isCodeOrPathLike(val) || isIdentifierLike(val)) continue;
        const st = charClasses(val);
        if (st.upper === 0 || st.lower === 0 || st.digit === 0) continue;
        if (shannonEntropy(val) < 3.8) continue;

        const beforeStart = Math.max(0, valIdx - 140);
        const before = (extCtx || '') + '\n' + text.slice(beforeStart, valIdx);
        const nearbyStart = Math.max(0, valIdx - 260);
        const nearby = (extCtx || '') + '\n' + text.slice(nearbyStart, Math.min(text.length, valEnd + 160));
        const hasExplicitCtx = AWS_SECRET_CONTEXT_RE.test(before);
        const hasPairedAkia = (nearby.includes('AKIA') || nearby.includes('ASIA')) && /\bsecret/i.test(before);
        if (hasExplicitCtx || hasPairedAkia) {
          onMatch('aws-secret-key', 'high', valIdx, valEnd, val);
        }
      }
    }

    // 3b. Twilio Auth Token: 32 lowercase hex chars with explicit Twilio auth token context
    const hasTwilioHint = TWILIO_CONTEXT_RE.test(extCtx || '') || TWILIO_CONTEXT_RE.test(text);
    if (hasTwilioHint) {
      const re32 = /\b([0-9a-f]{32})\b/g;
      let m;
      let iter = 0;
      while ((m = re32.exec(text)) !== null) {
        if ((++iter & 63) === 0 && nowMs() >= deadline) return true;
        const val = m[1];
        const valIdx = m.index;
        const valEnd = valIdx + val.length;
        if (spans.overlaps(valIdx, valEnd)) continue;
        if (isPlaceholderValue(val, val)) continue;
        if (shannonEntropy(val) < 3.1) continue;
        const beforeStart = Math.max(0, valIdx - 100);
        const before = (extCtx || '') + '\n' + text.slice(beforeStart, valIdx);
        if (TWILIO_CONTEXT_RE.test(before)) {
          onMatch('twilio-key', 'medium', valIdx, valEnd, val);
        }
      }
    }
    return false;
  }

  // Stage 4: Generic high-entropy secret assignments & Authorization Bearer headers
  // Linear O(N) scanners: anchored on ':' / '=' separators and literal keywords (zero backtracking!)
  const HEADER_SET_RE = /\.(?:setRequestHeader|setHeader|set|append)[ \t]{0,4}\([ \t]{0,4}['"]([A-Za-z][A-Za-z0-9_-]{1,47})['"][ \t]{0,4},[ \t]{0,4}['"`]([^\s'"`\\]{16,200})['"`]/g;
  const BEARER_RE = /\bBearer[ \t]+([A-Za-z0-9._~+/=-]{16,200})(?=$|[\s'"`,;)}\]])/g;

  function isKeyNameChar(c) {
    return isAlphaNum(c) || c === 95 || c === 45 || c === 46; // _ - .
  }

  function isUnquotedValChar(c) {
    return isAlphaNum(c) || c === 43 || c === 47 || c === 61 || c === 95 || c === 46 || c === 45; // + / = _ . -
  }

  function validateGenericSecretValue(val, keyName) {
    if (!val || val.length < 16 || val.length > 200) return false;
    if (UUID_RE.test(val) || SRI_HASH_RE.test(val)) return false;
    if (isSvgOrCssValue(val) || isCodeOrPathLike(val) || isIdentifierLike(val)) return false;
    if (isPlaceholderValue(val, val)) return false;
    if (/^(?:pk_(?:live|test)_|AIza|6L)/.test(val)) return false;

    const hex = isHexStr(val);
    if (hex && HEX_HASH_LENGTHS.has(val.length)) {
      if (!keyName || !/(?:secret|signing|hmac|encryption|master|private|bearer|api[_-]?key|auth[_-]?token|access[_-]?token)/i.test(keyName)) {
        return false;
      }
      return shannonEntropy(val) >= 3.4;
    }

    const st = charClasses(val);
    const ent = shannonEntropy(val);
    if (st.classes < 2) return false;
    if (st.digit === 0) {
      if (st.upper === 0 || st.lower === 0) return false;
      if (ent < 4.15) return false;
    } else {
      const minEnt = val.length >= 24 ? 3.5 : 3.4;
      if (ent < minEnt) return false;
    }
    return true;
  }

  function scanGenericSecrets(text, deadline, spans, extCtx, onMatch) {
    // 4a. Authorization: Bearer <token>
    if (text.includes('Bearer')) {
      BEARER_RE.lastIndex = 0;
      let bm;
      let iter = 0;
      while ((bm = BEARER_RE.exec(text)) !== null) {
        if ((++iter & 63) === 0 && nowMs() >= deadline) return true;
        const val = bm[1];
        const valIdx = bm.index + bm[0].length - val.length;
        const valEnd = valIdx + val.length;
        if (spans.overlaps(valIdx, valEnd)) continue;
        if (validateGenericSecretValue(val, 'bearer_token')) {
          onMatch('generic-secret', 'medium', valIdx, valEnd, val);
        }
      }
    }

    // 4b. Strictly linear O(N) separator-anchored key=val / key:val scanner
    const len = text.length;
    for (let i = 0; i < len; i++) {
      if ((i & 4095) === 0 && nowMs() >= deadline) return true;
      const ch = text.charCodeAt(i);
      if (ch !== 61 && ch !== 58) continue; // '=' or ':'
      // Skip '==', '===', '=>'
      if (ch === 61 && i + 1 < len && (text.charCodeAt(i + 1) === 61 || text.charCodeAt(i + 1) === 62)) {
        i++;
        continue;
      }
      if (ch === 61 && i > 0 && (text.charCodeAt(i - 1) === 61 || text.charCodeAt(i - 1) === 33 || text.charCodeAt(i - 1) === 60 || text.charCodeAt(i - 1) === 62)) {
        continue;
      }

      // Scan backward at most 56 chars for LHS key name
      let kEnd = i - 1;
      while (kEnd >= 0 && (text.charCodeAt(kEnd) === 32 || text.charCodeAt(kEnd) === 9)) kEnd--;
      if (kEnd < 0) continue;
      const closeQ = text.charCodeAt(kEnd);
      const hasLhsQuote = (closeQ === 39 || closeQ === 34);
      if (hasLhsQuote) kEnd--;
      let kStart = kEnd;
      const kMin = Math.max(0, kEnd - 48);
      while (kStart >= kMin && isKeyNameChar(text.charCodeAt(kStart))) kStart--;
      kStart++;
      const kLen = kEnd - kStart + 1;
      if (kLen < 2 || kLen > 48) continue;
      const firstKeyCh = text.charCodeAt(kStart);
      if (!((firstKeyCh >= 65 && firstKeyCh <= 90) || (firstKeyCh >= 97 && firstKeyCh <= 122))) continue;
      const keyName = text.slice(kStart, kEnd + 1);
      if (!GENERIC_KEY_ALLOW_RE.test(keyName) || GENERIC_KEY_DENY_RE.test(keyName)) continue;

      // Scan forward from separator for RHS value
      let vPos = i + 1;
      let wsCount = 0;
      while (vPos < len && wsCount < 4 && (text.charCodeAt(vPos) === 32 || text.charCodeAt(vPos) === 9)) {
        vPos++;
        wsCount++;
      }
      if (vPos >= len) continue;
      const vStartCh = text.charCodeAt(vPos);
      let valStart;
      let valEnd;
      if (vStartCh === 39 || vStartCh === 34 || vStartCh === 96) {
        valStart = vPos + 1;
        let p = valStart;
        const pMax = Math.min(len, valStart + 201);
        let closed = false;
        while (p < pMax) {
          const c = text.charCodeAt(p);
          if (c === vStartCh) { closed = true; break; }
          if (c === 92 || c <= 32) break; // backslash or whitespace
          p++;
        }
        if (!closed) continue;
        valEnd = p;
      } else {
        valStart = vPos;
        let p = valStart;
        const pMax = Math.min(len, valStart + 201);
        while (p < pMax && isUnquotedValChar(text.charCodeAt(p))) p++;
        valEnd = p;
      }
      const vLen = valEnd - valStart;
      if (vLen < 16 || vLen > 200) continue;
      if (spans.overlaps(valStart, valEnd)) continue;
      const val = text.slice(valStart, valEnd);
      if (!validateGenericSecretValue(val, keyName)) continue;
      onMatch('generic-secret', 'medium', valStart, valEnd, val);
    }

    // 4b-2. Header setter calls: setRequestHeader('X-Api-Key', '...')
    if (text.includes('.set') || text.includes('.append')) {
      HEADER_SET_RE.lastIndex = 0;
      let hm;
      let iter = 0;
      while ((hm = HEADER_SET_RE.exec(text)) !== null) {
        if ((++iter & 63) === 0 && nowMs() >= deadline) return true;
        const keyName = hm[1];
        const val = hm[2] || '';
        if (!val || !GENERIC_KEY_ALLOW_RE.test(keyName) || GENERIC_KEY_DENY_RE.test(keyName)) continue;
        const valIdx = text.indexOf(val, hm.index + keyName.length);
        if (valIdx < 0) continue;
        const valEnd = valIdx + val.length;
        if (spans.overlaps(valIdx, valEnd)) continue;
        if (!validateGenericSecretValue(val, keyName)) continue;
        onMatch('generic-secret', 'medium', valIdx, valEnd, val);
      }
    }

    // 4c. For decoded single-layer base64 values that are a bare raw token whose key name was in extCtx
    if (extCtx && text.length >= 16 && text.length <= 200 && !/[\r\n\s]/.test(text)) {
      if (!spans.overlaps(0, text.length)) {
        const keyMatch = /['"]?([A-Za-z][A-Za-z0-9_.-]{1,47})['"]?[ \t]{0,4}(?:=|:)[ \t]{0,4}(?:atob|Buffer\.from)?[ \t(]{0,6}['"`]?$/.exec(extCtx.trim());
        if (keyMatch) {
          const keyName = keyMatch[1];
          if (GENERIC_KEY_ALLOW_RE.test(keyName) && !GENERIC_KEY_DENY_RE.test(keyName)) {
            if (validateGenericSecretValue(text, keyName)) {
              onMatch('generic-secret', 'medium', 0, text.length, text);
            }
          }
        }
      }
    }

    return false;
  }

  // Stage 5: Single-layer Base64 candidate scanner (strictly bounded, zero recursion)
  function scanSingleLayerBase64(text, deadline, spans, opts, scanInnerFn) {
    let candidatesDecoded = 0;
    let totalDecodedBytes = 0;
    let truncatedReason = null;
    const maxCandidates = opts.maxBase64Candidates;
    const maxTotalBytes = opts.maxBase64TotalBytes;
    const maxTokenLen = DEFAULTS.maxBase64TokenLen;

    let i = 0;
    const len = text.length;
    while (i < len) {
      if ((i & 1023) === 0 && nowMs() >= deadline) {
        truncatedReason = 'max_ms_exceeded';
        break;
      }
      if (!isB64Char(text.charCodeAt(i))) {
        i++;
        continue;
      }
      const start = i;
      while (i < len && isB64Char(text.charCodeAt(i))) i++;
      const end = i;
      const tokLen = end - start;

      if (tokLen < 24 || tokLen > maxTokenLen) continue;
      if ((tokLen & 3) === 1) continue;
      if (spans.overlaps(start, end)) continue;

      // Skip data URIs (data:image/png;base64,... etc.) and SRI hashes (sha256-...)
      const preStart = Math.max(0, start - 64);
      const prefixCtx = text.slice(preStart, start);
      if (/data:[a-z0-9.+-]+\/[a-z0-9.+-]+[^'"`\s]{0,32};base64,\s*$/i.test(prefixCtx)) continue;
      if (/(?:sha256|sha384|sha512)-$/i.test(prefixCtx)) continue;

      const tok = text.slice(start, end);
      // Skip UUIDs, pure hex hashes, plain lowercase/snake/kebab identifiers
      if (UUID_RE.test(tok)) continue;
      const hasExplicitDecodeCtx = /(?:atob|Buffer\.from|base64|decodeBase64)\s*\(\s*['"`]?$/i.test(prefixCtx);
      if (!hasExplicitDecodeCtx) {
        if (isHexStr(tok) && HEX_HASH_LENGTHS.has(tokLen)) continue;
        if (/^[a-z0-9_-]+$/.test(tok)) continue; // Base64 of printable ASCII always contains uppercase
        if (/^[A-Z0-9_]+$/.test(tok) && tok.includes('_')) continue; // CONSTANT_NAME
        if (tok.includes('/') && /\/[a-z]{2,}\//.test(tok)) continue; // URL/file path
      }

      if (candidatesDecoded >= maxCandidates || totalDecodedBytes >= maxTotalBytes) {
        truncatedReason = 'max_base64_budget_exceeded';
        break;
      }

      const decoded = decodeBase64Ascii(tok);
      candidatesDecoded++;
      if (!decoded) continue;
      totalDecodedBytes += decoded.length;

      // Skip benign SVG/HTML/CSS/data URI payloads inside base64
      const trimmed = decoded.trim();
      if (trimmed.length < 16) continue;
      if (/^<(?:svg|\?xml|!doctype|html|div|span|style|p)\b/i.test(trimmed)) continue;

      // Pass short original context before the base64 token for contextual rules
      const origCtx = text.slice(Math.max(0, start - 100), start);
      scanInnerFn(decoded, start, origCtx);
    }

    return { candidatesDecoded, truncatedReason };
  }

  function scanSecretsInternal(text, filename, lineStarts, opts, deadline, encoding, overrideOffset, extCtx, out) {
    const spans = createSpanTracker();
    let timedOut = false;

    function recordFinding(type, classification, confidence, matchStart, matchEnd, rawVal) {
      if (out.secrets.length + out.publicByDesign.length >= opts.maxFindingsPerFile) {
        pushUnique(out.truncationReasons, 'max_findings_exceeded');
        out.truncated = true;
        return;
      }
      spans.add(matchStart, matchEnd);
      const coordOffset = overrideOffset != null ? overrideOffset : matchStart;
      const lc = offsetToLineCol(lineStarts, coordOffset);
      const source = formatSource(filename, lc.line, lc.col);
      const dedupKey = classification + '|' + type + '|' + source + '|' + hashId64(rawVal);
      if (out.seen.has(dedupKey)) return;
      out.seen.add(dedupKey);

      const id = (classification === 'public-by-design' ? 'pub_' : 'sec_') + hashId64(dedupKey);
      // STRICT: Default finding object contains ONLY the 8 approved non-sensitive fields!
      const finding = {
        id,
        type,
        classification,
        prefix: safePrefix(rawVal),
        length: rawVal.length,
        source,
        confidence,
        encoding,
      };
      if (classification === 'public-by-design') {
        out.publicByDesign.push(finding);
      } else {
        out.secrets.push(finding);
      }
      if (opts.includeEphemeralRaw === true) {
        out.ephemeralRawById[id] = rawVal;
      }
    }

    // Stage 1 & 2: Public-by-design rules first, then structured provider secrets
    for (let rIdx = 0; rIdx < PROVIDER_RULES.length; rIdx++) {
      if (nowMs() >= deadline) { timedOut = true; break; }
      const rule = PROVIDER_RULES[rIdx];
      if (rule.hint && !text.includes(rule.hint)) continue;
      rule.re.lastIndex = 0;
      let m;
      let iter = 0;
      while ((m = rule.re.exec(text)) !== null) {
        if ((++iter & 63) === 0 && nowMs() >= deadline) { timedOut = true; break; }
        const val = rule.captureGroup ? m[rule.captureGroup] : m[0];
        if (!val) continue;
        const start = rule.captureGroup ? m.index + m[0].indexOf(val) : m.index;
        const end = start + val.length;
        if (spans.overlaps(start, end)) continue;
        if (rule.validate && !rule.validate(val, start, text, extCtx, m)) continue;
        recordFinding(rule.type, rule.classification, rule.confidence, start, end, val);
      }
      if (timedOut) break;
    }

    // Stage 2b: PEM Private Keys
    if (!timedOut && text.includes('-----BEGIN ')) {
      timedOut = scanPemPrivateKeys(text, deadline, (start, end, val) => {
        if (!spans.overlaps(start, end)) {
          recordFinding('pem-private-key', 'secret', 'high', start, end, val);
        }
      });
    }

    // Stage 2c: Auth JWTs
    if (!timedOut) {
      timedOut = scanJwtTokens(text, deadline, spans, (start, end, val) => {
        recordFinding('jwt-auth', 'secret', 'high', start, end, val);
      });
    }

    // Stage 3: Contextual provider secrets (AWS Secret Key, Twilio 32-hex Auth Token)
    if (!timedOut) {
      timedOut = scanContextualProviderSecrets(text, deadline, spans, extCtx, (type, conf, start, end, val) => {
        recordFinding(type, 'secret', conf, start, end, val);
      });
    }

    // Stage 4: Generic high-entropy secret assignments
    if (!timedOut) {
      timedOut = scanGenericSecrets(text, deadline, spans, extCtx, (type, conf, start, end, val) => {
        recordFinding(type, 'secret', conf, start, end, val);
      });
    }

    if (timedOut) {
      out.truncated = true;
      pushUnique(out.truncationReasons, 'max_ms_exceeded');
    }

    return spans;
  }

  function scanSecrets(inputText, options) {
    const startMs = nowMs();
    const o = options && typeof options === 'object' ? options : {};
    const filename = String(o.filename || o.source || o.url || '<inline>');
    const maxBytes = clampInt(o.maxBytes, DEFAULTS.maxBytes, 1024, 16 * 1024 * 1024);
    const maxMs = clampInt(o.maxMs, DEFAULTS.maxMs, 5, 10000);
    const includeEphemeralRaw = o.includeEphemeralRaw === true;
    const maxBase64Candidates = clampInt(o.maxBase64Candidates, DEFAULTS.maxBase64Candidates, 0, 1024);
    const maxBase64TotalBytes = clampInt(o.maxBase64TotalBytes, DEFAULTS.maxBase64TotalBytes, 0, 512 * 1024);
    const maxFindingsPerFile = clampInt(o.maxFindingsPerFile, DEFAULTS.maxFindingsPerFile, 1, 5000);

    const sliced = sliceToMaxBytes(inputText, maxBytes);
    const text = sliced.text;
    const deadline = startMs + maxMs;
    const lineStarts = buildLineStarts(text);

    const out = {
      secrets: [],
      publicByDesign: [],
      seen: new Set(),
      truncated: sliced.truncated,
      truncationReasons: sliced.truncated ? ['max_bytes_exceeded'] : [],
      ephemeralRawById: includeEphemeralRaw ? Object.create(null) : null,
    };

    const runOpts = {
      includeEphemeralRaw,
      maxBase64Candidates,
      maxBase64TotalBytes,
      maxFindingsPerFile,
    };

    // Pass 1: Raw scan
    const rawSpans = scanSecretsInternal(text, filename, lineStarts, runOpts, deadline, 'raw', null, '', out);

    // Pass 2: Strictly single-layer Base64 scan (never recurses)
    let b64Decoded = 0;
    if (maxBase64Candidates > 0 && nowMs() < deadline) {
      const b64Res = scanSingleLayerBase64(text, deadline, rawSpans, runOpts, (decoded, origStart, origCtx) => {
        scanSecretsInternal(decoded, filename, lineStarts, runOpts, deadline, 'base64', origStart, origCtx, out);
      });
      b64Decoded = b64Res.candidatesDecoded;
      if (b64Res.truncatedReason) {
        out.truncated = true;
        pushUnique(out.truncationReasons, b64Res.truncatedReason);
      }
    }

    const result = {
      secrets: out.secrets,
      publicByDesign: out.publicByDesign,
      truncated: out.truncated,
      truncationReasons: out.truncationReasons,
      stats: {
        originalChars: sliced.originalChars,
        scannedChars: sliced.scannedChars,
        durationMs: Number((nowMs() - startMs).toFixed(2)),
        base64CandidatesDecoded: b64Decoded,
      },
    };
    if (includeEphemeralRaw) {
      result.ephemeralRawById = Object.assign({}, out.ephemeralRawById);
    }
    return result;
  }

  // =========================================================================
  // 2. ENDPOINTS & SOURCEMAP SCANNER
  // =========================================================================

  const MIME_PREFIXES = new Set([
    'application', 'text', 'image', 'audio', 'video', 'font', 'multipart',
    'message', 'model', 'chemical', 'x-conference',
  ]);

  const NON_API_HOSTS = new Set([
    'www.w3.org', 'w3.org', 'schemas.xmlsoap.org', 'schemas.openxmlformats.org',
    'schemas.microsoft.com', 'purl.org', 'schema.org', 'creativecommons.org',
    'spdx.org', 'opensource.org', 'ns.adobe.com', 'xml.org', 'www.xml.org',
    'fonts.googleapis.com', 'fonts.gstatic.com', 'cdn.jsdelivr.net', 'unpkg.com',
    'cdnjs.cloudflare.com', 'developer.mozilla.org', 'www.mozilla.org',
    'ecma-international.org', 'www.ietf.org', 'tools.ietf.org', 'www.rfc-editor.org',
  ]);

  const STATIC_EXT_RE = /\.(?:css|scss|sass|less|png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|woff2?|ttf|eot|otf|mp3|mp4|wav|ogg|webm|avi|mov|m4a|m4v|zip|tar|gz|bz2|7z|rar|wasm|map|js|mjs|cjs|ts|tsx|jsx|md|txt|log)(?:$|[?#])/i;
  const DOC_EXPORT_EXT_RE = /\.(?:pdf|csv|xlsx?|docx?|pptx?)(?:$|[?#])/i;

  const STATIC_DIR_RE = /^\/(?:static|assets|images|img|icons|fonts|media|styles|css|chunks|bundles|dist|build|vendor|node_modules|public\/(?:img|images|css|fonts|icons|js|assets)|_next\/static)\//i;

  const DATE_LIKE_RE = /^(?:\d{4}\/\d{1,2}\/\d{1,2}|\d{1,2}\/\d{1,2}\/\d{2,4}|YYYY\/MM\/DD|MM\/DD\/YYYY|DD\/MM\/YYYY)$/i;

  const KNOWN_ENDPOINT_PREFIX_RE = /^\/(?:api|v[0-9]+|graphql|gql|auth|oauth|oauth2|oidc|sso|saml|login|logout|signin|signout|signup|register|token|tokens|session|sessions|admin|internal|private|debug|metrics|health|healthz|ready|readyz|status|webhook|webhooks|callback|ws|wss|socket|socket\.io|rpc|trpc|rest|users|user|account|accounts|profile|me|billing|payments?|checkout|orders?|invoices?|orgs?|organizations?|tenants?|teams?|workspaces?|projects?|settings|config|export|import|upload|download|files?|documents?|search|reports?|audit|logs?|roles?|permissions?|keys?|secrets?|notifications?|messages?|events?|stream|subscribe|dashboard|portal|console|wp-json|_api|_next\/data|cgi-bin|services?)(?:$|[/?#])/i;

  const JS_EXPR_START_KEYWORDS = new Set([
    'return', 'typeof', 'void', 'delete', 'in', 'instanceof', 'new', 'case',
    'throw', 'yield', 'await', 'of', 'else', 'do',
  ]);

  const HTTP_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i;

  function isMimeType(s) {
    const slash = s.indexOf('/');
    if (slash <= 0) return false;
    const prefix = s.slice(0, slash).toLowerCase();
    if (!MIME_PREFIXES.has(prefix)) return false;
    const rest = s.slice(slash + 1);
    return /^[a-z0-9*][a-z0-9.+_-]{0,64}(?:\s*;.*)?$/i.test(rest);
  }

  function isStaticOrDecoyPath(s, inHttpCall) {
    if (!s || s.length < 2) return true;
    if (s === '/' || s === '//' || s === '/*') return true;
    if (/[\r\n\t\x00-\x1f]/.test(s)) return true;
    if (/\s/.test(s)) return true;
    if (isMimeType(s)) return true;
    if (DATE_LIKE_RE.test(s)) return true;
    if (/^[A-Za-z_]+\/[A-Za-z_]+$/.test(s) && !inHttpCall) {
      // Timezone / locale / UA / MIME-like without leading slash
      return true;
    }
    if (/^(?:javascript|mailto|tel|data|blob|about|chrome|chrome-extension|file|urn):/i.test(s)) return true;
    if (s.startsWith('#')) return true;
    if (s.startsWith('//') && !/^\/\/[a-z0-9.-]+\.[a-z]{2,}\//i.test(s)) return true;

    // Strip query & hash for extension/path checks
    let clean = s;
    const hIdx = clean.indexOf('#');
    if (hIdx >= 0) clean = clean.slice(0, hIdx);
    const qIdx = clean.indexOf('?');
    if (qIdx >= 0) clean = clean.slice(0, qIdx);

    if (STATIC_EXT_RE.test(clean)) return true;
    if (DOC_EXPORT_EXT_RE.test(clean) && !KNOWN_ENDPOINT_PREFIX_RE.test(clean) && !inHttpCall) return true;
    if (STATIC_DIR_RE.test(clean)) return true;
    if (/^\.{1,2}\//.test(clean) && !inHttpCall) return true; // relative module imports ./foo ../bar

    // Reject regex-looking strings or weird punctuation
    if (/[<>|"'\\^`*]/.test(clean.replace(/\$\{[^}]+\}/g, ''))) return true;
    if (clean.startsWith('/^') || /\/[gimsuy]{1,4}$/.test(clean) && !KNOWN_ENDPOINT_PREFIX_RE.test(clean)) {
      // Careful: /api/v1/g is valid, while /[a-z]+/g has [ or + or ^
      if (/[\[\]()+*?\\^$]/.test(clean.replace(/\$\{[^}]+\}/g, ''))) return true;
    }

    // Check full URLs against non-API hosts (W3C XML namespaces, CDN fonts, spec URLs)
    if (/^(?:https?|wss?):\/\//i.test(s)) {
      let host = '';
      let pathname = '/';
      try {
        const u = new URL(s.replace(/\$\{[^}]+\}/g, '__P__').replace(/\{[^}]+\}/g, '__P__'));
        host = u.hostname.toLowerCase();
        pathname = u.pathname;
      } catch {
        return true;
      }
      if (NON_API_HOSTS.has(host)) return true;
      if (host.endsWith('.w3.org') || host.endsWith('.xmlsoap.org') || host.endsWith('.openxmlformats.org')) return true;
      if (!inHttpCall && (
        host === 'storage.googleapis.com' || host.endsWith('.storage.googleapis.com') ||
        host.endsWith('.blob.core.windows.net') || /\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/.test(host) ||
        /^s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/.test(host)
      )) return true;
      if (STATIC_EXT_RE.test(pathname)) return true;
      if (STATIC_DIR_RE.test(pathname)) return true;
      // Reject bare namespace/doc URLs like http://example.org/ns/...
      if (/^\/(?:ns|xmlns|schema|schemas|2000\/svg|1999\/xhtml|1999\/xlink)\b/i.test(pathname)) return true;
      // Reject URLs with embedded credentials in endpoint output (db/basic auth)
      if (/^https?:\/\/[^/@\s]+:[^/@\s]+@/.test(s)) return true;
      return false;
    }

    // Non-URL path checks
    if (!clean.startsWith('/')) {
      if (!inHttpCall) return true;
      // In explicit HTTP call, reject obviously non-path strings (single plain word with no / and not graphql/login)
      if (!clean.includes('/') && !/^(?:graphql|gql|login|logout|token|health|metrics|status|upload|search)$/i.test(clean)) {
        return true;
      }
      // Reject dates & MIME & regexes even inside calls
      if (DATE_LIKE_RE.test(clean) || isMimeType(clean)) return true;
      if (/^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|UTF-8|utf8|json|text|blob|arraybuffer|cors|no-cors|same-origin|include|omit|reload|no-cache)$/i.test(clean)) {
        return true;
      }
    } else {
      // Leading '/' path
      // Reject date-like /2026/12/29
      if (/^\/\d{4}\/\d{1,2}\/\d{1,2}\/?$/.test(clean)) return true;
      // Reject filesystem/source-tree paths unless in explicit HTTP call
      if (!inHttpCall && /^\/(?:usr|etc|var|opt|home|root|tmp|src|lib|bin|node_modules)\//i.test(clean)) return true;
      // Reject single-char paths like /a or /g unless in HTTP call
      if (clean.length < 3 && !inHttpCall) return true;
      // Reject paths with consecutive invalid chars or regex charclasses
      const noTpl = clean.replace(/\$\{[^}]+\}/g, 'P').replace(/\{[^}]+\}/g, 'P');
      if (!/^\/[A-Za-z0-9._~:@!$&+,;=%/-]+$/.test(noTpl)) return true;
      if (noTpl.includes('//')) return true;
    }

    return false;
  }

  function extractParamsFromPath(rawPath) {
    const params = [];
    const s = String(rawPath || '');
    const hIdx = s.indexOf('#');
    const noHash = hIdx >= 0 ? s.slice(0, hIdx) : s;
    const qIdx = noHash.indexOf('?');
    const pathPart = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash;
    const queryPart = qIdx >= 0 ? noHash.slice(qIdx + 1) : '';

    // 1. Template interpolations ${var} or ${encodeURIComponent(var)} or ${obj.prop}
    const tplRe = /\$\{([^}]{1,64})\}/g;
    let tm;
    while ((tm = tplRe.exec(noHash)) !== null) {
      const expr = tm[1].trim();
      const wrap = /^(?:encodeURIComponent|String|Number)\(\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\)$/.exec(expr);
      const ident = wrap ? wrap[1] : expr;
      const leaf = ident.includes('.') ? ident.slice(ident.lastIndexOf('.') + 1) : ident;
      if (/^[A-Za-z_][A-Za-z0-9_]{0,39}$/.test(leaf) && !/^(?:base|baseUrl|baseURL|apiBase|API_BASE|API_URL|origin|host|prefix)$/i.test(leaf)) {
        pushUnique(params, leaf);
      }
    }

    // 2. Colon path params /:id
    const colonRe = /\/:([A-Za-z_][A-Za-z0-9_]{0,39})(?=$|\/)/g;
    let cm;
    while ((cm = colonRe.exec(pathPart)) !== null) {
      pushUnique(params, cm[1]);
    }

    // 3. Brace path params /{id} (excluding ${...})
    const braceRe = /\/\{([A-Za-z_][A-Za-z0-9_]{0,39})\}(?=$|\/)/g;
    let bm;
    while ((bm = braceRe.exec(pathPart)) !== null) {
      pushUnique(params, bm[1]);
    }

    // 4. Query string param names
    if (queryPart) {
      const pairs = queryPart.split('&');
      for (let i = 0; i < pairs.length; i++) {
        const eq = pairs[i].indexOf('=');
        const key = (eq >= 0 ? pairs[i].slice(0, eq) : pairs[i]).trim();
        if (/^[A-Za-z_][A-Za-z0-9_.-]{0,39}$/.test(key)) {
          pushUnique(params, key);
        }
      }
    }

    return params;
  }

  function extractParamsFromCallContext(after) {
    const params = [];
    if (!after) return params;
    // Look for params: { a: ..., b: ... } or new URLSearchParams({ a: ..., b: ... })
    const pObjRe = /(?:params\s*:\s*|URLSearchParams\s*\(\s*)\{([^{}]{1,200})\}/;
    const pm = pObjRe.exec(after.slice(0, 220));
    if (pm) {
      const inner = pm[1];
      const keyRe = /['"]?([A-Za-z_][A-Za-z0-9_]{0,31})['"]?\s*(?::|,|$)/g;
      let km;
      while ((km = keyRe.exec(inner)) !== null) {
        if (!/^(?:true|false|null|undefined)$/.test(km[1])) {
          pushUnique(params, km[1]);
        }
      }
    }
    return params;
  }

  function normalizeEndpointKey(rawPath) {
    let s = String(rawPath || '').trim();
    const hIdx = s.indexOf('#');
    if (hIdx >= 0) s = s.slice(0, hIdx);
    const qIdx = s.indexOf('?');
    if (qIdx >= 0) s = s.slice(0, qIdx);
    return s
      .replace(/\$\{[^}]+\}/g, '{param}')
      .replace(/\{[^}]+\}/g, '{param}')
      .replace(/:[A-Za-z_][A-Za-z0-9_]*/g, '{param}');
  }

  // Single-pass O(N) JS lexer: extracts string literals, template literals, and sourceMappingURL
  // while cleanly skipping comments and regex literals.
  function lexJavaScriptStrings(text, deadline) {
    const tokens = [];
    let sourceMappingURL = null;
    let timedOut = false;

    const len = text.length;
    let i = 0;
    let lastSig = 'expr_start'; // 'expr_start' | 'value'

    while (i < len) {
      if ((i & 4095) === 0 && nowMs() >= deadline) {
        timedOut = true;
        break;
      }
      const ch = text.charCodeAt(i);

      // Whitespace
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 12 || ch === 11) {
        i++;
        continue;
      }

      // Line comment //
      if (ch === 47 && i + 1 < len && text.charCodeAt(i + 1) === 47) {
        const cStart = i + 2;
        const nl = text.indexOf('\n', cStart);
        const cEnd = nl >= 0 ? nl : len;
        const comment = text.slice(cStart, cEnd).trim();
        const sm = /^[#@]\s*sourceMappingURL=(\S+)/.exec(comment);
        if (sm) sourceMappingURL = sm[1];
        i = nl >= 0 ? nl + 1 : len;
        continue;
      }

      // Block comment /* ... */
      if (ch === 47 && i + 1 < len && text.charCodeAt(i + 1) === 42) {
        const cStart = i + 2;
        const close = text.indexOf('*/', cStart);
        const cEnd = close >= 0 ? close : len;
        const comment = text.slice(cStart, cEnd).trim();
        const sm = /^[#@]\s*sourceMappingURL=(\S+)/.exec(comment);
        if (sm) sourceMappingURL = sm[1];
        i = close >= 0 ? close + 2 : len;
        continue;
      }

      // Regex literal vs division operator
      if (ch === 47 && lastSig === 'expr_start') {
        i++;
        let inClass = false;
        while (i < len) {
          const rc = text.charCodeAt(i);
          if (rc === 92) { i += 2; continue; } // escape
          if (rc === 10 || rc === 13) break;   // unescaped newline ends regex attempt
          if (rc === 91) inClass = true;
          else if (rc === 93) inClass = false;
          else if (rc === 47 && !inClass) {
            i++;
            while (i < len && isAlphaNum(text.charCodeAt(i))) i++; // flags
            break;
          }
          i++;
        }
        lastSig = 'value';
        continue;
      }

      // Single or double quoted string (fast zero-concat slice path when unescaped)
      if (ch === 39 || ch === 34) {
        const quote = ch;
        const qStart = i;
        i++;
        const contentStart = i;
        let hasEscape = false;
        let closed = false;
        while (i < len) {
          const sc = text.charCodeAt(i);
          if (sc === 92 && i + 1 < len) {
            hasEscape = true;
            i += 2;
            continue;
          }
          if (sc === quote) {
            closed = true;
            break;
          }
          if (sc === 10 || sc === 13) break;
          i++;
        }
        const rawLen = i - contentStart;
        const qEnd = closed ? i : i - 1;
        if (closed) i++;
        if (rawLen >= 2 && rawLen <= 2048) {
          let val;
          if (!hasEscape) {
            val = text.slice(contentStart, contentStart + rawLen);
          } else {
            val = '';
            const endPos = contentStart + rawLen;
            for (let p = contentStart; p < endPos; p++) {
              const sc = text.charCodeAt(p);
              if (sc === 92 && p + 1 < endPos) {
                const nxt = text.charCodeAt(p + 1);
                if (nxt === 110) val += '\n';
                else if (nxt === 114) val += '\r';
                else if (nxt === 116) val += '\t';
                else val += text[p + 1];
                p++;
              } else {
                val += text[p];
              }
            }
          }
          if (val.length >= 2 && val.length <= 2048) {
            tokens.push({
              value: val,
              quoteStart: qStart,
              contentStart,
              quoteEnd: qEnd,
              isTemplate: false,
            });
          }
        }
        lastSig = 'value';
        continue;
      }

      // Template literal `...` (fast slice path when no escapes)
      if (ch === 96) {
        const qStart = i;
        i++;
        const contentStart = i;
        let hasEscape = false;
        let closed = false;
        while (i < len) {
          const sc = text.charCodeAt(i);
          if (sc === 92 && i + 1 < len) {
            hasEscape = true;
            i += 2;
            continue;
          }
          if (sc === 36 && i + 1 < len && text.charCodeAt(i + 1) === 123) {
            i += 2;
            let depth = 1;
            while (i < len && depth > 0) {
              const ec = text.charCodeAt(i);
              if (ec === 123) depth++;
              else if (ec === 125) depth--;
              else if (ec === 39 || ec === 34) {
                const eq = ec;
                i++;
                while (i < len) {
                  if (text.charCodeAt(i) === 92) { i += 2; continue; }
                  if (text.charCodeAt(i) === eq) break;
                  i++;
                }
              }
              i++;
            }
            continue;
          }
          if (sc === 96) {
            closed = true;
            break;
          }
          i++;
        }
        const rawLen = i - contentStart;
        const qEnd = closed ? i : i - 1;
        if (closed) i++;
        if (rawLen >= 2 && rawLen <= 2048) {
          const val = !hasEscape
            ? text.slice(contentStart, contentStart + rawLen)
            : text.slice(contentStart, contentStart + rawLen).replace(/\\(.)/g, '$1');
          if (val.length >= 2 && val.length <= 2048) {
            tokens.push({
              value: val,
              quoteStart: qStart,
              contentStart,
              quoteEnd: qEnd,
              isTemplate: true,
            });
          }
        }
        lastSig = 'value';
        continue;
      }

      // Identifier / keyword
      if ((ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95 || ch === 36) {
        const idStart = i;
        i++;
        while (i < len) {
          const ic = text.charCodeAt(i);
          if (isIdentChar(ic) || ic === 36) i++;
          else break;
        }
        const word = text.slice(idStart, i);
        lastSig = JS_EXPR_START_KEYWORDS.has(word) ? 'expr_start' : 'value';
        continue;
      }

      // Number
      if (ch >= 48 && ch <= 57) {
        i++;
        while (i < len && (isAlphaNum(text.charCodeAt(i)) || text.charCodeAt(i) === 46)) i++;
        lastSig = 'value';
        continue;
      }

      // Punctuators
      if (ch === 41 || ch === 93 || ch === 125) { // ) ] }
        lastSig = 'value';
        i++;
        continue;
      }
      lastSig = 'expr_start';
      i++;
    }

    return { tokens, sourceMappingURL, timedOut };
  }

  function analyzeEndpointContext(text, tok) {
    const beforeStart = Math.max(0, tok.quoteStart - 120);
    const before = text.slice(beforeStart, tok.quoteStart);
    const afterEnd = Math.min(text.length, tok.quoteEnd + 1 + 240);
    const after = text.slice(tok.quoteEnd + 1, afterEnd);

    let inHttpCall = false;
    let inRouteProp = false;
    let method = 'UNKNOWN';
    let confidence = 'low';
    let kind = 'route';
    let extraParams = [];

    // 1. XHR open('METHOD', url)
    const xhrM = /\.open\s*\(\s*['"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"]\s*,\s*$/i.exec(before);
    if (xhrM) {
      inHttpCall = true;
      method = xhrM[1].toUpperCase();
      confidence = 'high';
      kind = 'api';
    }

    // 2. fetch(url, opts)
    if (!inHttpCall && /(?:^|[^A-Za-z0-9_$])fetch\s*\(\s*$/.test(before)) {
      inHttpCall = true;
      confidence = 'high';
      kind = 'api';
      const methM = /,\s*\{[^{}]{0,200}\bmethod\s*:\s*['"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"]/i.exec(after);
      method = methM ? methM[1].toUpperCase() : 'GET';
      extraParams = extractParamsFromCallContext(after);
    }

    // 3. HTTP client method calls: axios.get(, api.post(, client.delete(, http.patch(, r.put(, etc.
    if (!inHttpCall) {
      const cliM = /\.(get|post|put|patch|delete|del|head|options)\s*\(\s*$/i.exec(before);
      if (cliM) {
        // Avoid Map.get / Set.delete / URLSearchParams.get / localStorage.get / Reflect.get / headers.get
        const isNonHttpGet = /\b(?:headers|params|searchParams|query|map|cache|store|storage|localStorage|sessionStorage|cookies|Reflect|Object|Map|WeakMap|Set|FormData)\s*\.\s*(?:get|delete)\s*\(\s*$/i.test(before);
        if (!isNonHttpGet) {
          inHttpCall = true;
          const rawM = cliM[1].toUpperCase();
          method = rawM === 'DEL' ? 'DELETE' : rawM;
          confidence = 'high';
          kind = 'api';
          extraParams = extractParamsFromCallContext(after);
        }
      }
    }

    // 4. WebSocket / EventSource / sendBeacon
    if (!inHttpCall && /\bnew\s+WebSocket\s*\(\s*$/.test(before)) {
      inHttpCall = true;
      method = 'WS';
      confidence = 'high';
      kind = 'websocket';
    } else if (!inHttpCall && /\bnew\s+EventSource\s*\(\s*$/.test(before)) {
      inHttpCall = true;
      method = 'GET';
      confidence = 'high';
      kind = 'api';
    } else if (!inHttpCall && /\.sendBeacon\s*\(\s*$/.test(before)) {
      inHttpCall = true;
      method = 'POST';
      confidence = 'high';
      kind = 'api';
    }

    // 5. axios({ url: '...', method: '...' }) / request config object / router config
    if (!inHttpCall) {
      const propM = /\b(url|uri|endpoint|path|route|action|href|to|redirect|callbackUrl|webhookUrl|graphqlUrl|wsUrl|apiUrl|baseURL|baseUrl)\s*:\s*$/i.exec(before);
      if (propM) {
        const pName = propM[1].toLowerCase();
        inRouteProp = true;
        if (pName === 'url' || pName === 'uri' || pName === 'endpoint' || pName === 'apiurl' || pName === 'graphqlurl' || pName === 'wsurl' || pName === 'baseurl') {
          inHttpCall = true;
          confidence = 'high';
          kind = pName === 'wsurl' ? 'websocket' : (pName === 'graphqlurl' ? 'graphql' : 'api');
        } else {
          confidence = 'medium';
          kind = 'route';
        }
        // Look for sibling method: '...' in surrounding object literal
        const objWin = before.slice(Math.max(0, before.lastIndexOf('{'))) + after.slice(0, Math.min(after.length, 180));
        const methM = /\bmethod\s*:\s*['"](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"]/i.exec(objWin);
        if (methM) method = methM[1].toUpperCase();
        extraParams = extractParamsFromCallContext(after);
      }
    }

    // 6. Router navigation calls: navigate('/...'), push('/...'), replace('/...'), location.assign('/...')
    if (!inHttpCall && !inRouteProp) {
      if (/\b(?:navigate|push|replace|assign|pushState|replaceState|route)\s*\([^()]{0,40}$/.test(before) ||
          /\.href\s*=\s*$/.test(before)) {
        inRouteProp = true;
        confidence = 'medium';
        kind = 'route';
        method = 'GET';
      }
    }

    // 7. String concatenation: "/api/users/" + id + "/orders"
    let assembled = tok.value;
    if (assembled.startsWith('/') || /^(?:https?|wss?):\/\//i.test(assembled)) {
      // Check if immediately preceded by `<ident> + ` (e.g. BASE_URL + "/v1/users")
      // Keep tok.value starting at `/` so line:col stays exact!
      // Check if immediately followed by `+ ident` (or `+ encodeURIComponent(ident)`)
      let cursor = 0;
      let segs = 0;
      while (segs < 4) {
        const rest = after.slice(cursor);
        const plusIdent = /^\s*\+\s*(?:encodeURIComponent\s*\(\s*)?([A-Za-z_$][A-Za-z0-9_$.]{0,40})(?:\s*\))?/.exec(rest);
        if (!plusIdent) break;
        const identName = plusIdent[1];
        // Stop if followed by `(` (function call other than encodeURIComponent)
        const nextCharAfter = rest[plusIdent[0].length];
        if (nextCharAfter === '(') break;
        // Only glue path segments or query values
        if (assembled.endsWith('/') || assembled.endsWith('=')) {
          assembled += '${' + identName + '}';
          cursor += plusIdent[0].length;
          segs++;
          const plusLit = /^\s*\+\s*(['"])([^'"\r\n]{1,120})\1/.exec(after.slice(cursor));
          if (plusLit && (plusLit[2].startsWith('/') || plusLit[2].startsWith('?') || plusLit[2].startsWith('&'))) {
            assembled += plusLit[2];
            cursor += plusLit[0].length;
          }
        } else {
          break;
        }
      }
    }

    // Strip leading `${BASE_URL}` or `${origin}` prefix from template literals if followed by `/...`
    if (/^\$\{[A-Za-z_$][A-Za-z0-9_$.]{0,40}\}\//.test(assembled)) {
      const slashIdx = assembled.indexOf('}/');
      assembled = assembled.slice(slashIdx + 1);
    }

    // Infer graphql / websocket kind & method from URL/path
    if (/^wss?:\/\//i.test(assembled) || /^\/(?:ws|wss|socket\.io)(?:$|[/?#])/i.test(assembled)) {
      kind = 'websocket';
      if (method === 'UNKNOWN') method = 'WS';
      confidence = 'high';
    } else if (/\/(?:graphql|gql)(?:$|[/?#])/i.test(assembled)) {
      kind = 'graphql';
      if (method === 'UNKNOWN') method = 'POST';
      confidence = 'high';
    } else if (/^https?:\/\//i.test(assembled)) {
      if (kind === 'route') kind = 'url';
      let urlPathname = '';
      try {
        urlPathname = new URL(assembled.replace(/\$\{[^}]+\}/g, 'P').replace(/\{[^}]+\}/g, 'P')).pathname;
      } catch {
        urlPathname = '';
      }
      if (confidence === 'low' && (KNOWN_ENDPOINT_PREFIX_RE.test(urlPathname) || /\/\/(?:api|auth|graphql|ws|admin|internal|backend|gateway|rpc)\./i.test(assembled))) {
        confidence = 'high';
        kind = 'api';
      }
    } else if (KNOWN_ENDPOINT_PREFIX_RE.test(assembled)) {
      kind = 'api';
      if (confidence === 'low') confidence = 'high';
    }

    return {
      assembled,
      inHttpCall,
      inRouteProp,
      method,
      confidence,
      kind,
      extraParams,
    };
  }

  // Lightweight linear HTML extractor for <form action>, <a href>, data-url, hx-*, and inline <script>
  function scanHtmlEndpoints(text, filename, lineStarts, deadline, addEndpoint) {
    // Only run HTML attribute extraction when text looks like HTML markup
    if (!/<(?:!doctype|html|head|body|form|a|input|script|div|button)\b/i.test(text)) {
      return false;
    }

    // 1. Forms: <form ... action="..." method="..."> ... </form>
    const formOpenRe = /<form\b([^<>]{0,512})>/gi;
    let fm;
    let iter = 0;
    while ((fm = formOpenRe.exec(text)) !== null) {
      if ((++iter & 31) === 0 && nowMs() >= deadline) return true;
      const attrs = fm[1];
      const actM = /\baction\s*=\s*(?:"([^"]{1,512})"|'([^']{1,512})')/i.exec(attrs);
      if (!actM) continue;
      const actionVal = actM[1] || actM[2] || '';
      if (isStaticOrDecoyPath(actionVal, true)) continue;
      const methM = /\bmethod\s*=\s*(?:"([A-Za-z]{3,7})"|'([A-Za-z]{3,7})')/i.exec(attrs);
      const rawMeth = (methM && (methM[1] || methM[2]) || 'GET').toUpperCase();
      const method = HTTP_METHOD_RE.test(rawMeth) ? rawMeth : 'GET';

      // Collect <input|select|textarea name="..."> inside form
      const formStart = fm.index + fm[0].length;
      const closeIdx = text.toLowerCase().indexOf('</form>', formStart);
      const formBody = text.slice(formStart, closeIdx >= 0 ? Math.min(closeIdx, formStart + 8192) : Math.min(text.length, formStart + 4096));
      const formParams = extractParamsFromPath(actionVal);
      const fieldRe = /<(?:input|select|textarea)\b[^<>]{0,256}\bname\s*=\s*(?:"([^"]{1,64})"|'([^']{1,64})')/gi;
      let nm;
      while ((nm = fieldRe.exec(formBody)) !== null) {
        const fn = nm[1] || nm[2];
        if (fn && /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(fn)) pushUnique(formParams, fn);
      }

      const valOffset = fm.index + fm[0].indexOf(actionVal);
      addEndpoint(actionVal, method, formParams, valOffset, 'high', 'form');
    }

    // 2. Anchor links <a href="...">, hx-(get|post|put|patch|delete)="...", data-(url|endpoint|api)="..."
    const attrRe = /<(?:a|button|div|span|section|li)\b[^<>]{0,400}\b(href|hx-get|hx-post|hx-put|hx-patch|hx-delete|data-url|data-endpoint|data-api)\s*=\s*(?:"([^"]{2,512})"|'([^']{2,512})')/gi;
    let am;
    while ((am = attrRe.exec(text)) !== null) {
      if ((++iter & 31) === 0 && nowMs() >= deadline) return true;
      const attrName = am[1].toLowerCase();
      const val = am[2] || am[3] || '';
      const isHx = attrName.startsWith('hx-');
      const isData = attrName.startsWith('data-');
      if (isStaticOrDecoyPath(val, isHx || isData)) continue;
      if (attrName === 'href' && !val.startsWith('/') && !/^https?:\/\//i.test(val)) continue;
      const method = isHx ? attrName.slice(3).toUpperCase() : 'GET';
      const valOffset = am.index + am[0].lastIndexOf(val);
      addEndpoint(val, method, extractParamsFromPath(val), valOffset, isHx || isData ? 'high' : 'medium', attrName === 'href' ? 'link' : 'api');
    }

    return false;
  }

  function scanEndpoints(inputText, options) {
    const startMs = nowMs();
    const o = options && typeof options === 'object' ? options : {};
    const filename = String(o.filename || o.source || o.url || '<inline>');
    const maxBytes = clampInt(o.maxBytes, DEFAULTS.maxBytes, 1024, 16 * 1024 * 1024);
    const maxMs = clampInt(o.maxMs, DEFAULTS.maxMs, 5, 10000);
    const maxFindings = clampInt(o.maxFindingsPerFile, DEFAULTS.maxFindingsPerFile, 1, 5000);

    const sliced = sliceToMaxBytes(inputText, maxBytes);
    const text = sliced.text;
    const deadline = startMs + maxMs;
    const lineStarts = buildLineStarts(text);

    const endpoints = [];
    const byKey = new Map();
    const truncationReasons = sliced.truncated ? ['max_bytes_exceeded'] : [];
    let truncated = sliced.truncated;

    function addEndpoint(rawPath, method, params, offset, confidence, kind) {
      const cleanPath = String(rawPath || '').trim();
      if (!cleanPath) return;
      const normKey = normalizeEndpointKey(cleanPath);
      if (!normKey) return;

      const existing = byKey.get(normKey);
      if (existing) {
        // Merge params & upgrade method/confidence if more specific
        for (let i = 0; i < params.length; i++) pushUnique(existing.params, params[i]);
        if (existing.method === 'UNKNOWN' && method && method !== 'UNKNOWN') {
          existing.method = method;
        }
        const rank = { high: 3, medium: 2, low: 1 };
        if ((rank[confidence] || 0) > (rank[existing.confidence] || 0)) {
          existing.confidence = confidence;
        }
        return;
      }

      if (endpoints.length >= maxFindings) {
        truncated = true;
        pushUnique(truncationReasons, 'max_findings_exceeded');
        return;
      }

      const lc = offsetToLineCol(lineStarts, Math.max(0, offset));
      const entry = {
        path: cleanPath,
        url: cleanPath,
        method: method || 'UNKNOWN',
        params: params.slice(),
        source: formatSource(filename, lc.line, lc.col),
        line: lc.line,
        col: lc.col,
        confidence,
        kind,
      };
      byKey.set(normKey, entry);
      endpoints.push(entry);
    }

    // 1. Lex JS strings/template literals (skipping comments & regex literals)
    const lexed = lexJavaScriptStrings(text, deadline);
    if (lexed.timedOut) {
      truncated = true;
      pushUnique(truncationReasons, 'max_ms_exceeded');
    }

    for (let i = 0; i < lexed.tokens.length; i++) {
      if (i > 0 && (i & 63) === 0 && nowMs() >= deadline) {
        truncated = true;
        pushUnique(truncationReasons, 'max_ms_exceeded');
        break;
      }
      const tok = lexed.tokens[i];
      const v = tok.value;
      // Fast pre-filter: must contain '/' and skip obvious MIME types/dates before regex context checks
      if (!v.includes('/')) continue;
      if (isMimeType(v) || DATE_LIKE_RE.test(v)) continue;

      const ctx = analyzeEndpointContext(text, tok);
      const candidate = ctx.assembled;

      if (isStaticOrDecoyPath(candidate, ctx.inHttpCall)) continue;

      // Determine whether to accept based on context & path quality
      const isFullUrl = /^(?:https?|wss?):\/\//i.test(candidate);
      const isKnownPrefix = KNOWN_ENDPOINT_PREFIX_RE.test(candidate);
      const hasMultiSegSlash = candidate.startsWith('/') && candidate.indexOf('/', 1) > 1;
      const hasParamSeg = candidate.startsWith('/') && (candidate.includes('/:') || candidate.includes('/{') || candidate.includes('/${'));

      let accept = false;
      let confidence = ctx.confidence;

      if (ctx.inHttpCall) {
        accept = true;
        confidence = 'high';
      } else if (isFullUrl) {
        accept = true;
        if (confidence === 'low') confidence = 'medium';
      } else if (isKnownPrefix) {
        accept = true;
        if (confidence === 'low') confidence = 'high';
      } else if (ctx.inRouteProp && candidate.startsWith('/')) {
        accept = true;
        if (confidence === 'low') confidence = 'medium';
      } else if (hasParamSeg) {
        accept = true;
        if (confidence === 'low') confidence = 'medium';
      } else if (hasMultiSegSlash) {
        // Bare multi-segment leading-slash path: ensure segments are clean route words
        const noQuery = candidate.split(/[?#]/)[0];
        const segs = noQuery.split('/').filter(Boolean);
        if (segs.length >= 2 && segs.length <= 8 && segs.every((seg) => /^[A-Za-z0-9_.:{}$-]{1,48}$/.test(seg))) {
          accept = true;
          confidence = 'low';
        }
      }

      if (!accept) continue;

      const params = extractParamsFromPath(candidate);
      for (let pi = 0; pi < ctx.extraParams.length; pi++) {
        pushUnique(params, ctx.extraParams[pi]);
      }

      // If template had `${BASE}/path`, adjust offset to the `/` inside the template literal
      let offset = tok.contentStart;
      if (tok.value !== candidate && tok.value.startsWith('${')) {
        const slashPos = tok.value.indexOf('}/');
        if (slashPos >= 0) offset = tok.contentStart + slashPos + 1;
      }

      addEndpoint(candidate, ctx.method, params, offset, confidence, ctx.kind);
    }

    // 2. HTML attributes (<form action>, <a href>, hx-*, data-url)
    if (nowMs() < deadline) {
      const htmlTimedOut = scanHtmlEndpoints(text, filename, lineStarts, deadline, addEndpoint);
      if (htmlTimedOut) {
        truncated = true;
        pushUnique(truncationReasons, 'max_ms_exceeded');
      }
    }

    return {
      endpoints,
      sourceMappingURL: lexed.sourceMappingURL,
      truncated,
      truncationReasons,
      stats: {
        originalChars: sliced.originalChars,
        scannedChars: sliced.scannedChars,
        durationMs: Number((nowMs() - startMs).toFixed(2)),
      },
    };
  }

  // =========================================================================
  // 3. CLOUD STORAGE BUCKET SCANNER (AWS S3, GCS, AZURE BLOB -- REPORT-ONLY)
  // =========================================================================

  // Anchored linear regexes (all start with scheme literal, bounded character classes)
  const BUCKET_RULES = [
    {
      provider: 'aws-s3',
      hint: 'amazonaws.com',
      // Virtual-hosted: https://<bucket>.s3[.<region>|-<region>].amazonaws.com[/...]
      re: /https?:\/\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-](?:dualstack\.)?(?:website[.-])?([a-z]{2}-[a-z]+-\d|accelerate))?\.amazonaws\.com(?:\/[^\s'"`<>?#)]{0,256})?/gi,
      extract(m) {
        const bucket = m[1].toLowerCase();
        const region = m[2] ? m[2].toLowerCase() : null;
        return {
          provider: 'aws-s3',
          bucket,
          region,
          url: m[0],
        };
      },
    },
    {
      provider: 'aws-s3',
      hint: 'amazonaws.com',
      // Path-style: https://s3[.<region>|-<region>].amazonaws.com/<bucket>[/...]
      re: /https?:\/\/s3(?:[.-]([a-z]{2}-[a-z]+-\d))?\.amazonaws\.com\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:\/[^\s'"`<>?#)]{0,256})?/gi,
      extract(m) {
        const region = m[1] ? m[1].toLowerCase() : null;
        const bucket = m[2].toLowerCase();
        return {
          provider: 'aws-s3',
          bucket,
          region,
          url: m[0],
        };
      },
    },
    {
      provider: 'aws-s3',
      hint: 's3://',
      re: /\bs3:\/\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:\/[^\s'"`<>?#)]{0,256})?/gi,
      extract(m) {
        return {
          provider: 'aws-s3',
          bucket: m[1].toLowerCase(),
          region: null,
          url: m[0],
        };
      },
    },
    {
      provider: 'gcs',
      hint: 'storage.googleapis.com',
      // Virtual-hosted: https://<bucket>.storage.googleapis.com[/...]
      re: /https?:\/\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com(?:\/[^\s'"`<>?#)]{0,256})?/gi,
      extract(m) {
        return {
          provider: 'gcs',
          bucket: m[1].toLowerCase(),
          region: null,
          url: m[0],
        };
      },
    },
    {
      provider: 'gcs',
      hint: 'storage.googleapis.com',
      // Path-style: https://storage.googleapis.com/<bucket>[/...]
      re: /https?:\/\/storage\.googleapis\.com\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?:\/[^\s'"`<>?#)]{0,256})?/gi,
      extract(m) {
        const bucket = m[1].toLowerCase();
        if (bucket === 'storage') return null; // avoid /storage/v1/...
        return {
          provider: 'gcs',
          bucket,
          region: null,
          url: m[0],
        };
      },
    },
    {
      provider: 'gcs',
      hint: 'storage.cloud.google.com',
      re: /https?:\/\/storage\.cloud\.google\.com\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?:\/[^\s'"`<>?#)]{0,256})?/gi,
      extract(m) {
        return {
          provider: 'gcs',
          bucket: m[1].toLowerCase(),
          region: null,
          url: m[0],
        };
      },
    },
    {
      provider: 'gcs',
      hint: '/storage/v1/b/',
      re: /https?:\/\/(?:www\.)?(?:storage\.)?googleapis\.com\/storage\/v1\/b\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?:\/[^\s'"`<>?#)]{0,256})?/gi,
      extract(m) {
        return {
          provider: 'gcs',
          bucket: m[1].toLowerCase(),
          region: null,
          url: m[0],
        };
      },
    },
    {
      provider: 'gcs',
      hint: 'gs://',
      re: /\bgs:\/\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])(?:\/[^\s'"`<>?#)]{0,256})?/gi,
      extract(m) {
        return {
          provider: 'gcs',
          bucket: m[1].toLowerCase(),
          region: null,
          url: m[0],
        };
      },
    },
    {
      provider: 'azure-blob',
      hint: '.blob.core.',
      re: /https?:\/\/([a-z0-9]{3,24})\.blob\.core\.(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)(?:\/([a-z0-9][a-z0-9-]{1,61}[a-z0-9])(?:\/[^\s'"`<>?#)]{0,256})?)?/gi,
      extract(m) {
        const account = m[1].toLowerCase();
        const container = m[2] ? m[2].toLowerCase() : null;
        return {
          provider: 'azure-blob',
          bucket: container ? account + '/' + container : account,
          account,
          container,
          region: null,
          url: m[0],
        };
      },
    },
  ];

  function scanBuckets(sources, options) {
    const startMs = nowMs();
    const o = options && typeof options === 'object' ? options : {};
    const maxBytes = clampInt(o.maxBytes, DEFAULTS.maxBytes, 1024, 16 * 1024 * 1024);
    const maxMs = clampInt(o.maxMs, DEFAULTS.maxMs, 5, 10000);
    const deadline = startMs + maxMs;

    const list = [];
    if (typeof sources === 'string') {
      list.push({ text: sources, filename: String(o.filename || '<inline>') });
    } else if (Array.isArray(sources)) {
      for (let i = 0; i < sources.length; i++) {
        const item = sources[i];
        if (typeof item === 'string') {
          list.push({ text: item, filename: String(o.filename || 'network:' + (i + 1)) });
        } else if (item && typeof item === 'object') {
          const text = typeof item.text === 'string' ? item.text
            : typeof item.content === 'string' ? item.content
            : typeof item.url === 'string' ? item.url : '';
          const fn = String(item.filename || item.source || item.name || item.url || '<inline>');
          if (text) list.push({ text, filename: fn });
        }
      }
    }

    const byKey = new Map();
    const buckets = [];
    let truncated = false;
    const truncationReasons = [];

    for (let si = 0; si < list.length; si++) {
      if (nowMs() >= deadline) {
        truncated = true;
        pushUnique(truncationReasons, 'max_ms_exceeded');
        break;
      }
      const entry = list[si];
      const sliced = sliceToMaxBytes(entry.text, maxBytes);
      if (sliced.truncated) {
        truncated = true;
        pushUnique(truncationReasons, 'max_bytes_exceeded');
      }
      const text = sliced.text;
      const lowerText = text.toLowerCase();
      let lineStarts = null;

      for (let ri = 0; ri < BUCKET_RULES.length; ri++) {
        if (nowMs() >= deadline) {
          truncated = true;
          pushUnique(truncationReasons, 'max_ms_exceeded');
          break;
        }
        const rule = BUCKET_RULES[ri];
        if (!lowerText.includes(rule.hint)) continue;
        rule.re.lastIndex = 0;
        let m;
        let iter = 0;
        while ((m = rule.re.exec(text)) !== null) {
          if ((++iter & 63) === 0 && nowMs() >= deadline) {
            truncated = true;
            pushUnique(truncationReasons, 'max_ms_exceeded');
            break;
          }
          const info = rule.extract(m);
          if (!info) continue;
          // Strip trailing punctuation often glued in text/JSON/markdown
          const cleanUrl = info.url.replace(/[.,;:'")\]}]+$/, '');
          if (!lineStarts) lineStarts = buildLineStarts(text);
          const lc = offsetToLineCol(lineStarts, m.index);
          const srcLoc = formatSource(entry.filename, lc.line, lc.col);
          const key = info.provider + '|' + info.bucket;

          const existing = byKey.get(key);
          if (existing) {
            if (existing.sources.length < 5) pushUnique(existing.sources, srcLoc);
            if (!existing.region && info.region) existing.region = info.region;
          } else {
            const rec = {
              provider: info.provider,
              bucket: info.bucket,
              url: cleanUrl,
              source: srcLoc,
              sources: [srcLoc],
              passiveNote: 'report-only; no existence or ACL check performed',
            };
            if (info.region) rec.region = info.region;
            if (info.account) rec.account = info.account;
            if (info.container !== undefined && info.container !== null) rec.container = info.container;
            byKey.set(key, rec);
            buckets.push(rec);
          }
        }
      }
    }

    return {
      buckets,
      truncated,
      truncationReasons,
      stats: {
        sourcesScanned: list.length,
        durationMs: Number((nowMs() - startMs).toFixed(2)),
      },
    };
  }

  // =========================================================================
  // 4. EVIDENCE-BACKED TECHNOLOGY DETECTOR
  // =========================================================================

  function normalizeHeadersMap(headers) {
    const map = Object.create(null);
    if (!headers) return map;
    if (Array.isArray(headers)) {
      for (let i = 0; i < headers.length; i++) {
        const item = headers[i];
        let k = '';
        let v = '';
        if (Array.isArray(item) && item.length >= 2) {
          k = String(item[0] || '').trim().toLowerCase();
          v = String(item[1] || '').trim();
        } else if (item && typeof item === 'object') {
          k = String(item.name || item.key || '').trim().toLowerCase();
          v = String(item.value || '').trim();
        }
        if (k) map[k] = map[k] ? map[k] + ', ' + v : v;
      }
    } else if (typeof headers === 'object') {
      for (const key of Object.keys(headers)) {
        const k = String(key).trim().toLowerCase();
        const raw = headers[key];
        const v = Array.isArray(raw) ? raw.join(', ') : String(raw == null ? '' : raw).trim();
        if (k) map[k] = v;
      }
    }
    return map;
  }

  function normalizeMetaList(metaTags) {
    const list = [];
    if (!metaTags) return list;
    if (Array.isArray(metaTags)) {
      for (let i = 0; i < metaTags.length; i++) {
        const m = metaTags[i];
        if (!m || typeof m !== 'object') continue;
        const name = String(m.name || m.property || m.httpEquiv || m['http-equiv'] || '').trim().toLowerCase();
        const content = String(m.content || '').trim();
        if (name && content) list.push({ name, content });
      }
    } else if (typeof metaTags === 'object') {
      for (const k of Object.keys(metaTags)) {
        const name = String(k).trim().toLowerCase();
        const content = String(metaTags[k] == null ? '' : metaTags[k]).trim();
        if (name && content) list.push({ name, content });
      }
    }
    return list;
  }

  function normalizeStringSet(input) {
    const out = [];
    if (Array.isArray(input)) {
      for (let i = 0; i < input.length; i++) {
        const s = String(input[i] || '').trim();
        if (s) out.push(s);
      }
    } else if (input && typeof input === 'object') {
      for (const k of Object.keys(input)) {
        if (input[k]) out.push(String(k).trim());
      }
    }
    return out;
  }

  function clipDetail(s) {
    const str = String(s || '').replace(/[\r\n]+/g, ' ').trim();
    return str.length > 120 ? str.slice(0, 117) + '...' : str;
  }

  function detectTech(input) {
    const inp = input && typeof input === 'object' ? input : {};
    const headers = normalizeHeadersMap(inp.headers);
    const cookieNames = normalizeStringSet(inp.cookieNames);
    const cookieSet = new Set(cookieNames);
    const cookieLowerSet = new Set(cookieNames.map((c) => c.toLowerCase()));
    const metaTags = normalizeMetaList(inp.metaTags);
    const scriptUrls = normalizeStringSet(inp.scriptUrls);
    const globals = new Set(normalizeStringSet(inp.globals));

    const found = new Map();

    function hit(name, category, confidence, source, detail, version) {
      let rec = found.get(name);
      if (!rec) {
        rec = {
          name,
          category,
          confidence,
          evidence: [],
        };
        found.set(name, rec);
      }
      if (confidence === 'high') rec.confidence = 'high';
      const evDetail = clipDetail(detail);
      const dup = rec.evidence.some((e) => e.source === source && e.detail === evDetail);
      if (!dup) rec.evidence.push({ source, detail: evDetail });
      // STRICT: ONLY attach version when explicitly extracted from concrete evidence!
      if (typeof version === 'string' && version.length > 0 && !rec.version) {
        rec.version = version;
      }
    }

    // --- Header-based detections ---
    const server = headers['server'] || '';
    const poweredBy = headers['x-powered-by'] || '';
    const via = headers['via'] || '';

    if (server) {
      const mNginx = /\bnginx(?:\/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(server);
      if (mNginx) hit('nginx', 'web-server', 'high', 'header', 'Server: ' + server, mNginx[1]);

      const mApache = /\bApache(?:\/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(server);
      if (mApache) hit('Apache HTTP Server', 'web-server', 'high', 'header', 'Server: ' + server, mApache[1]);

      const mIis = /\bMicrosoft-IIS(?:\/([0-9]+\.[0-9]+))?/i.exec(server);
      if (mIis) hit('Microsoft IIS', 'web-server', 'high', 'header', 'Server: ' + server, mIis[1]);

      if (/\bcloudflare\b/i.test(server)) hit('Cloudflare', 'cdn', 'high', 'header', 'Server: ' + server);
      if (/\bVercel\b/i.test(server)) hit('Vercel', 'hosting', 'high', 'header', 'Server: ' + server);
      if (/\bNetlify\b/i.test(server)) hit('Netlify', 'hosting', 'high', 'header', 'Server: ' + server);
      if (/\benvoy\b/i.test(server)) hit('Envoy', 'web-server', 'high', 'header', 'Server: ' + server);
      if (/\bAmazonS3\b/i.test(server)) hit('Amazon S3', 'hosting', 'high', 'header', 'Server: ' + server);
      if (/\bopenresty(?:\/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.test(server)) {
        const mOr = /\bopenresty(?:\/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(server);
        hit('OpenResty', 'web-server', 'high', 'header', 'Server: ' + server, mOr[1]);
      }
      if (/\bCaddy\b/i.test(server)) hit('Caddy', 'web-server', 'high', 'header', 'Server: ' + server);
    }

    if (poweredBy) {
      if (/\bExpress\b/i.test(poweredBy)) hit('Express', 'backend', 'high', 'header', 'X-Powered-By: ' + poweredBy);
      const mPhp = /\bPHP(?:\/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(poweredBy);
      if (mPhp) hit('PHP', 'backend', 'high', 'header', 'X-Powered-By: ' + poweredBy, mPhp[1]);
      if (/\bASP\.NET\b/i.test(poweredBy)) hit('ASP.NET', 'backend', 'high', 'header', 'X-Powered-By: ' + poweredBy);
      if (/\bNext\.js\b/i.test(poweredBy)) hit('Next.js', 'frontend', 'high', 'header', 'X-Powered-By: ' + poweredBy);
      const mPass = /\bPhusion Passenger(?:\/([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(poweredBy);
      if (mPass) hit('Ruby on Rails', 'backend', 'medium', 'header', 'X-Powered-By: ' + poweredBy, mPass[1]);
    }

    if (headers['x-aspnet-version']) {
      const v = /^([0-9]+\.[0-9]+(?:\.[0-9]+)*)/.exec(headers['x-aspnet-version']);
      hit('ASP.NET', 'backend', 'high', 'header', 'X-AspNet-Version: ' + headers['x-aspnet-version'], v ? v[1] : undefined);
    }
    if (headers['x-aspnetmvc-version']) {
      const v = /^([0-9]+\.[0-9]+(?:\.[0-9]+)*)/.exec(headers['x-aspnetmvc-version']);
      hit('ASP.NET MVC', 'backend', 'high', 'header', 'X-AspNetMvc-Version: ' + headers['x-aspnetmvc-version'], v ? v[1] : undefined);
    }
    if (headers['cf-ray']) hit('Cloudflare', 'cdn', 'high', 'header', 'CF-Ray: ' + headers['cf-ray']);
    if (headers['cf-cache-status']) hit('Cloudflare', 'cdn', 'high', 'header', 'CF-Cache-Status: ' + headers['cf-cache-status']);
    if (headers['x-amz-cf-id']) hit('Amazon CloudFront', 'cdn', 'high', 'header', 'X-Amz-Cf-Id present');
    if (headers['x-amz-cf-pop']) hit('Amazon CloudFront', 'cdn', 'high', 'header', 'X-Amz-Cf-Pop: ' + headers['x-amz-cf-pop']);
    if (via && /\bCloudFront\b/i.test(via)) hit('Amazon CloudFront', 'cdn', 'high', 'header', 'Via: ' + via);
    if (via && /\bvarnish\b/i.test(via)) hit('Varnish', 'cdn', 'high', 'header', 'Via: ' + via);
    if (headers['x-varnish']) hit('Varnish', 'cdn', 'high', 'header', 'X-Varnish present');
    if (headers['x-fastly-request-id'] || headers['fastly-debug-digest']) {
      hit('Fastly', 'cdn', 'high', 'header', headers['x-fastly-request-id'] ? 'X-Fastly-Request-ID present' : 'Fastly-Debug-Digest present');
    }
    if (headers['x-akamai-transformed'] || headers['akamai-grn']) {
      hit('Akamai', 'cdn', 'high', 'header', headers['x-akamai-transformed'] ? 'X-Akamai-Transformed: ' + headers['x-akamai-transformed'] : 'Akamai-GRN present');
    }
    if (headers['x-vercel-id'] || headers['x-vercel-cache']) {
      hit('Vercel', 'hosting', 'high', 'header', headers['x-vercel-cache'] ? 'X-Vercel-Cache: ' + headers['x-vercel-cache'] : 'X-Vercel-Id present');
    }
    if (headers['x-nf-request-id']) hit('Netlify', 'hosting', 'high', 'header', 'X-NF-Request-ID present');
    if (headers['x-envoy-upstream-service-time']) hit('Envoy', 'web-server', 'high', 'header', 'X-Envoy-Upstream-Service-Time present');
    if (headers['x-nextjs-cache']) hit('Next.js', 'frontend', 'high', 'header', 'X-Nextjs-Cache: ' + headers['x-nextjs-cache']);
    if (headers['x-drupal-cache'] || (headers['x-generator'] && /\bDrupal\b/i.test(headers['x-generator']))) {
      const mDr = /\bDrupal\s+([0-9]+(?:\.[0-9]+)*)/i.exec(headers['x-generator'] || '');
      hit('Drupal', 'cms', 'high', 'header', headers['x-generator'] ? 'X-Generator: ' + headers['x-generator'] : 'X-Drupal-Cache: ' + headers['x-drupal-cache'], mDr ? mDr[1] : undefined);
    }
    if (headers['x-shopid'] || headers['x-shardid']) {
      hit('Shopify', 'ecommerce', 'high', 'header', headers['x-shopid'] ? 'X-ShopId present' : 'X-ShardId present');
    }
    if (headers['x-application-context']) {
      hit('Spring Boot', 'backend', 'high', 'header', 'X-Application-Context present');
    }
    if (headers['x-pingback'] && /xmlrpc\.php/i.test(headers['x-pingback'])) {
      hit('WordPress', 'cms', 'high', 'header', 'X-Pingback: ' + headers['x-pingback']);
    }

    // --- Cookie-name detections (names ONLY; never inspects values) ---
    if (cookieSet.has('PHPSESSID')) hit('PHP', 'backend', 'high', 'cookie', 'cookie: PHPSESSID');
    if (cookieSet.has('JSESSIONID')) hit('Java Servlet', 'backend', 'high', 'cookie', 'cookie: JSESSIONID');
    if (cookieSet.has('ASP.NET_SessionId') || cookieNames.some((c) => c.startsWith('.AspNetCore.'))) {
      const matchName = cookieSet.has('ASP.NET_SessionId') ? 'ASP.NET_SessionId' : cookieNames.find((c) => c.startsWith('.AspNetCore.'));
      hit('ASP.NET', 'backend', 'high', 'cookie', 'cookie: ' + matchName);
    }
    if (cookieSet.has('connect.sid')) hit('Express', 'backend', 'medium', 'cookie', 'cookie: connect.sid');
    if (cookieLowerSet.has('laravel_session')) hit('Laravel', 'backend', 'high', 'cookie', 'cookie: laravel_session');
    if (cookieSet.has('csrftoken') && cookieSet.has('sessionid')) {
      hit('Django', 'backend', 'medium', 'cookie', 'cookies: csrftoken + sessionid');
    } else if (cookieSet.has('django_language')) {
      hit('Django', 'backend', 'high', 'cookie', 'cookie: django_language');
    }
    if (cookieSet.has('__cf_bm') || cookieSet.has('cf_clearance')) {
      hit('Cloudflare', 'cdn', 'high', 'cookie', 'cookie: ' + (cookieSet.has('__cf_bm') ? '__cf_bm' : 'cf_clearance'));
    }
    if (cookieSet.has('ak_bmsc') || cookieSet.has('bm_sz')) {
      hit('Akamai', 'cdn', 'high', 'cookie', 'cookie: ' + (cookieSet.has('ak_bmsc') ? 'ak_bmsc' : 'bm_sz'));
    }
    if (cookieNames.some((c) => c.startsWith('wordpress_logged_in_') || c.startsWith('wp-settings-'))) {
      hit('WordPress', 'cms', 'high', 'cookie', 'cookie: wordpress_* / wp-settings-*');
    }

    // --- Meta-tag detections ---
    for (let i = 0; i < metaTags.length; i++) {
      const mt = metaTags[i];
      if (mt.name === 'generator') {
        const mWp = /\bWordPress(?:\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(mt.content);
        if (mWp) hit('WordPress', 'cms', 'high', 'meta', 'meta[name=generator]: ' + mt.content, mWp[1]);

        const mDr = /\bDrupal(?:\s+([0-9]+(?:\.[0-9]+)*))?/i.exec(mt.content);
        if (mDr) hit('Drupal', 'cms', 'high', 'meta', 'meta[name=generator]: ' + mt.content, mDr[1]);

        const mNext = /\bNext\.js(?:\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(mt.content);
        if (mNext) hit('Next.js', 'frontend', 'high', 'meta', 'meta[name=generator]: ' + mt.content, mNext[1]);

        const mHugo = /\bHugo(?:\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(mt.content);
        if (mHugo) hit('Hugo', 'frontend', 'high', 'meta', 'meta[name=generator]: ' + mt.content, mHugo[1]);

        const mGatsby = /\bGatsby(?:\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(mt.content);
        if (mGatsby) hit('Gatsby', 'frontend', 'high', 'meta', 'meta[name=generator]: ' + mt.content, mGatsby[1]);

        const mAstro = /\bAstro(?:\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?))?/i.exec(mt.content);
        if (mAstro) hit('Astro', 'frontend', 'high', 'meta', 'meta[name=generator]: ' + mt.content, mAstro[1]);
      } else if (mt.name === 'csrf-param' && mt.content === 'authenticity_token') {
        hit('Ruby on Rails', 'backend', 'high', 'meta', 'meta[name=csrf-param]: authenticity_token');
      }
    }

    // --- Script URL detections ---
    for (let i = 0; i < scriptUrls.length; i++) {
      const u = scriptUrls[i];
      if (u.includes('/_next/static/')) hit('Next.js', 'frontend', 'high', 'script', 'script: ' + u);
      if (u.includes('/_nuxt/')) hit('Nuxt', 'frontend', 'high', 'script', 'script: ' + u);
      if (u.includes('/_app/immutable/')) hit('SvelteKit', 'frontend', 'high', 'script', 'script: ' + u);
      if (u.includes('/wp-content/') || u.includes('/wp-includes/')) hit('WordPress', 'cms', 'high', 'script', 'script: ' + u);
      if (/(?:^|\/\/)cdn\.shopify\.com\//i.test(u)) hit('Shopify', 'ecommerce', 'high', 'script', 'script: ' + u);

      const mJq = /\bjquery[-.]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js\b/i.exec(u);
      if (mJq) {
        hit('jQuery', 'library', 'high', 'script', 'script: ' + u, mJq[1]);
      } else if (/\bjquery(?:\.min)?\.js\b/i.test(u)) {
        hit('jQuery', 'library', 'high', 'script', 'script: ' + u);
      }

      const mReact = /\breact(?:-dom)?(?:@|[-.])([0-9]+\.[0-9]+\.[0-9]+)/i.exec(u);
      if (mReact) {
        hit('React', 'frontend', 'high', 'script', 'script: ' + u, mReact[1]);
      } else if (/\breact(?:-dom)?\.(?:production|development)(?:\.min)?\.js\b/i.test(u)) {
        hit('React', 'frontend', 'high', 'script', 'script: ' + u);
      }

      const mVue = /\bvue(?:@|[-.])([0-9]+\.[0-9]+\.[0-9]+)/i.exec(u);
      if (mVue) {
        hit('Vue.js', 'frontend', 'high', 'script', 'script: ' + u, mVue[1]);
      } else if (/\bvue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js\b/i.test(u)) {
        hit('Vue.js', 'frontend', 'high', 'script', 'script: ' + u);
      }

      const mAng = /\bangular(?:@|[-.])([0-9]+\.[0-9]+\.[0-9]+)/i.exec(u);
      if (mAng) {
        hit('Angular', 'frontend', 'high', 'script', 'script: ' + u, mAng[1]);
      }
    }

    // --- Observed page globals detections (site-authored globals only) ---
    if (globals.has('__NEXT_DATA__')) hit('Next.js', 'frontend', 'high', 'global', 'global: window.__NEXT_DATA__');
    if (globals.has('__NUXT__') || globals.has('$nuxt')) {
      hit('Nuxt', 'frontend', 'high', 'global', 'global: window.' + (globals.has('__NUXT__') ? '__NUXT__' : '$nuxt'));
    }
    if (globals.has('React')) hit('React', 'frontend', 'high', 'global', 'global: window.React');
    if (globals.has('Vue') || globals.has('__VUE__')) {
      hit('Vue.js', 'frontend', 'high', 'global', 'global: window.' + (globals.has('__VUE__') ? '__VUE__' : 'Vue'));
    }
    if (globals.has('angular') || globals.has('getAllAngularRootElements') || globals.has('ng')) {
      const g = globals.has('getAllAngularRootElements') ? 'getAllAngularRootElements' : (globals.has('angular') ? 'angular' : 'ng');
      hit('Angular', 'frontend', 'high', 'global', 'global: window.' + g);
    }
    if (globals.has('jQuery')) hit('jQuery', 'library', 'high', 'global', 'global: window.jQuery');
    if (globals.has('Shopify')) hit('Shopify', 'ecommerce', 'high', 'global', 'global: window.Shopify');
    if (globals.has('__sveltekit')) hit('SvelteKit', 'frontend', 'high', 'global', 'global: window.__sveltekit');

    const technologies = Array.from(found.values()).sort((a, b) => a.name.localeCompare(b.name));
    return { technologies };
  }

  // =========================================================================
  // 5. CSV FORMULA NEUTRALIZATION & CURSOR PAGINATION
  // =========================================================================

  function sanitizeCsvCell(val) {
    let s;
    if (val === null || val === undefined) {
      s = '';
    } else if (typeof val === 'object') {
      try { s = JSON.stringify(val); } catch { s = String(val); }
    } else {
      s = String(val);
    }
    // Strip NUL bytes defensively
    if (s.indexOf('\x00') >= 0) s = s.replace(/\x00/g, '');

    if (s.length > 0) {
      const first = s[0];
      const trimmedStart = s.replace(/^[ \t\r\n\v\f]+/, '');
      const trimmedFirst = trimmedStart.length > 0 ? trimmedStart[0] : '';
      if (CSV_FORMULA_CHARS.indexOf(first) >= 0 ||
          (trimmedFirst && '=+-@'.indexOf(trimmedFirst) >= 0)) {
        s = "'" + s;
      }
    }

    if (/[",\r\n\t]/.test(s)) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function formatCsvRow(cells) {
    if (!Array.isArray(cells)) return '';
    return cells.map((c) => sanitizeCsvCell(c)).join(',');
  }

  function exportReconCsv(report) {
    const r = report && typeof report === 'object' ? report : {};
    const lines = [];
    lines.push(formatCsvRow(['section', 'type_or_method', 'value_or_prefix', 'classification', 'confidence', 'source', 'extra']));

    for (const ep of Array.isArray(r.endpoints) ? r.endpoints : []) {
      lines.push(formatCsvRow([
        'endpoint',
        ep.method || 'UNKNOWN',
        ep.path || ep.url || '',
        ep.kind || 'route',
        ep.confidence || '',
        ep.source || '',
        Array.isArray(ep.params) ? ep.params.join(';') : '',
      ]));
    }
    for (const sec of Array.isArray(r.secrets) ? r.secrets : []) {
      // NEVER export raw secret values -- prefix (max 4 chars) & length only!
      lines.push(formatCsvRow([
        'secret',
        sec.type || '',
        (sec.prefix || '') + '... (len=' + (sec.length || 0) + ')',
        sec.classification || 'secret',
        sec.confidence || '',
        sec.source || '',
        sec.encoding || 'raw',
      ]));
    }
    for (const pub of Array.isArray(r.publicByDesign) ? r.publicByDesign : []) {
      lines.push(formatCsvRow([
        'public-by-design',
        pub.type || '',
        (pub.prefix || '') + '... (len=' + (pub.length || 0) + ')',
        pub.classification || 'public-by-design',
        pub.confidence || '',
        pub.source || '',
        pub.encoding || 'raw',
      ]));
    }
    for (const b of Array.isArray(r.buckets) ? r.buckets : []) {
      lines.push(formatCsvRow([
        'bucket',
        b.provider || '',
        b.url || b.bucket || '',
        'report-only',
        'high',
        b.source || '',
        b.bucket || '',
      ]));
    }
    for (const t of Array.isArray(r.technologies) ? r.technologies : []) {
      const ev = Array.isArray(t.evidence) ? t.evidence.map((e) => e.source + ':' + e.detail).join(' | ') : '';
      lines.push(formatCsvRow([
        'tech',
        t.category || '',
        t.name + (t.version ? ' ' + t.version : ''),
        'observed',
        t.confidence || '',
        '',
        ev,
      ]));
    }
    return lines.join('\r\n');
  }

  function parseCursorOffset(cursor) {
    if (cursor === null || cursor === undefined || cursor === '') return 0;
    const raw = typeof cursor === 'string' && cursor.startsWith('idx:') ? cursor.slice(4) : cursor;
    const n = Number(raw);
    if (!Number.isFinite(n) || n < 0) return 0;
    return Math.floor(n);
  }

  function formatReconPage(items, options) {
    const arr = Array.isArray(items) ? items : [];
    const o = options && typeof options === 'object' ? options : {};
    const limit = clampInt(o.limit, DEFAULTS.pageLimit, 1, DEFAULTS.maxPageLimit);
    const maxBytes = clampInt(o.maxBytes, DEFAULTS.pageMaxBytes, 128, 1024 * 1024);
    const offset = Math.min(arr.length, parseCursorOffset(o.cursor));
    const formatItem = typeof o.formatItem === 'function' ? o.formatItem : null;

    const returned = [];
    let usedBytes = 2; // '[]' envelope overhead
    let stoppedByBytes = false;
    let stoppedByLimit = false;

    for (let i = offset; i < arr.length; i++) {
      if (returned.length >= limit) {
        stoppedByLimit = true;
        break;
      }
      const entry = formatItem ? formatItem(arr[i], i) : arr[i];
      const serialized = typeof entry === 'string' ? entry : JSON.stringify(entry);
      const itemBytes = utf8ByteLength(serialized) + (returned.length > 0 ? 1 : 0);

      if (usedBytes + itemBytes > maxBytes) {
        if (returned.length === 0) {
          // Ensure forward progress by returning a bounded string representation if even 1 item overflows
          const clipped = serialized.slice(0, Math.max(32, maxBytes - 48)) + '...[truncated]';
          returned.push(typeof entry === 'string' ? clipped : { truncatedItem: clipped });
          usedBytes += utf8ByteLength(clipped);
        }
        stoppedByBytes = true;
        break;
      }

      returned.push(entry);
      usedBytes += itemBytes;
    }

    const nextOffset = offset + returned.length;
    const hasMore = nextOffset < arr.length;
    const truncationReasons = [];
    if (stoppedByBytes) pushUnique(truncationReasons, 'max_bytes_exceeded');
    if (hasMore && stoppedByLimit) pushUnique(truncationReasons, 'page_limit');
    const truncated = stoppedByBytes || hasMore;

    return {
      items: returned,
      total: arr.length,
      offset,
      count: returned.length,
      limit,
      hasMore,
      nextCursor: hasMore ? String(nextOffset) : null,
      bytes: usedBytes,
      maxBytes,
      truncated,
      truncationReasons,
    };
  }

  // =========================================================================
  // 6. FULL PASSIVE RECON REPORT ORCHESTRATOR
  // =========================================================================

  function buildReconReport(input, options) {
    const startMs = nowMs();
    const inp = input && typeof input === 'object' ? input : {};
    const o = options && typeof options === 'object' ? options : {};

    const maxBytesPerFile = clampInt(o.maxBytesPerFile != null ? o.maxBytesPerFile : o.maxBytes, DEFAULTS.maxBytes, 1024, 16 * 1024 * 1024);
    const maxMsPerFile = clampInt(o.maxMsPerFile != null ? o.maxMsPerFile : o.maxMs, DEFAULTS.maxMs, 5, 10000);
    const totalMaxMs = clampInt(o.totalMaxMs, DEFAULTS.totalMaxMs, 10, 30000);
    const includeEphemeralRaw = o.includeEphemeralRaw === true;
    const totalDeadline = startMs + totalMaxMs;

    const sources = Array.isArray(inp.sources) ? inp.sources : [];
    const networkUrls = Array.isArray(inp.networkUrls) ? inp.networkUrls : [];

    const endpoints = [];
    const endpointByKey = new Map();
    const secrets = [];
    const secretIds = new Set();
    const publicByDesign = [];
    const publicIds = new Set();
    const sourceMaps = [];
    const sourceMapSet = new Set();
    const ephemeralRawById = includeEphemeralRaw ? Object.create(null) : null;

    let truncated = false;
    const truncationReasons = [];
    let filesScanned = 0;

    const bucketInputs = [];

    for (let i = 0; i < sources.length; i++) {
      const rem = totalDeadline - nowMs();
      if (rem <= 0) {
        truncated = true;
        pushUnique(truncationReasons, 'total_max_ms_exceeded');
        break;
      }
      const src = sources[i];
      if (!src) continue;
      const text = typeof src === 'string' ? src : (typeof src.text === 'string' ? src.text : (typeof src.content === 'string' ? src.content : ''));
      const filename = typeof src === 'string' ? 'source_' + (i + 1) : String(src.filename || src.url || src.name || 'source_' + (i + 1));
      if (!text) continue;

      filesScanned++;
      const perFileBudget = Math.max(5, Math.min(maxMsPerFile, Math.floor(rem)));

      // 1. Endpoints
      const epRes = scanEndpoints(text, { filename, maxBytes: maxBytesPerFile, maxMs: perFileBudget });
      if (epRes.truncated) {
        truncated = true;
        for (const r of epRes.truncationReasons) pushUnique(truncationReasons, r);
      }
      if (epRes.sourceMappingURL) {
        const smKey = filename + '->' + epRes.sourceMappingURL;
        if (!sourceMapSet.has(smKey)) {
          sourceMapSet.add(smKey);
          sourceMaps.push({ source: filename, sourceMappingURL: epRes.sourceMappingURL });
        }
      }
      for (const ep of epRes.endpoints) {
        const k = normalizeEndpointKey(ep.path) + '|' + (ep.method || 'UNKNOWN');
        const ex = endpointByKey.get(k);
        if (ex) {
          for (const p of ep.params) pushUnique(ex.params, p);
        } else {
          endpointByKey.set(k, ep);
          endpoints.push(ep);
        }
      }

      // 2. Secrets
      const rem2 = totalDeadline - nowMs();
      if (rem2 <= 0) {
        truncated = true;
        pushUnique(truncationReasons, 'total_max_ms_exceeded');
        break;
      }
      const secRes = scanSecrets(text, {
        filename,
        maxBytes: maxBytesPerFile,
        maxMs: Math.max(5, Math.min(maxMsPerFile, Math.floor(rem2))),
        includeEphemeralRaw,
      });
      if (secRes.truncated) {
        truncated = true;
        for (const r of secRes.truncationReasons) pushUnique(truncationReasons, r);
      }
      for (const s of secRes.secrets) {
        if (!secretIds.has(s.id)) {
          secretIds.add(s.id);
          secrets.push(s);
          if (includeEphemeralRaw && secRes.ephemeralRawById && secRes.ephemeralRawById[s.id] !== undefined) {
            ephemeralRawById[s.id] = secRes.ephemeralRawById[s.id];
          }
        }
      }
      for (const p of secRes.publicByDesign) {
        if (!publicIds.has(p.id)) {
          publicIds.add(p.id);
          publicByDesign.push(p);
          if (includeEphemeralRaw && secRes.ephemeralRawById && secRes.ephemeralRawById[p.id] !== undefined) {
            ephemeralRawById[p.id] = secRes.ephemeralRawById[p.id];
          }
        }
      }

      bucketInputs.push({ text, filename });
    }

    for (let i = 0; i < networkUrls.length; i++) {
      const nu = networkUrls[i];
      if (typeof nu === 'string') {
        bucketInputs.push({ text: nu, filename: 'network' });
      } else if (nu && typeof nu === 'object' && typeof nu.url === 'string') {
        bucketInputs.push({ text: nu.url, filename: String(nu.source || 'network') });
      }
    }

    // 3. Cloud storage buckets
    let buckets = [];
    const remB = totalDeadline - nowMs();
    if (bucketInputs.length > 0 && remB > 0) {
      const bRes = scanBuckets(bucketInputs, {
        maxBytes: maxBytesPerFile,
        maxMs: Math.max(5, Math.floor(remB)),
      });
      buckets = bRes.buckets;
      if (bRes.truncated) {
        truncated = true;
        for (const r of bRes.truncationReasons) pushUnique(truncationReasons, r);
      }
    } else if (bucketInputs.length > 0) {
      truncated = true;
      pushUnique(truncationReasons, 'total_max_ms_exceeded');
    }

    // 4. Tech stack detection
    const techRes = detectTech({
      headers: inp.headers,
      cookieNames: inp.cookieNames,
      metaTags: inp.metaTags,
      scriptUrls: inp.scriptUrls,
      globals: inp.globals,
    });

    const report = {
      passiveOnly: true,
      url: String(inp.url || ''),
      counts: {
        endpoints: endpoints.length,
        secrets: secrets.length,
        publicByDesign: publicByDesign.length,
        buckets: buckets.length,
        technologies: techRes.technologies.length,
        sourceMaps: sourceMaps.length,
        filesScanned,
        filesTotal: sources.length,
      },
      endpoints,
      secrets,
      publicByDesign,
      buckets,
      technologies: techRes.technologies,
      sourceMaps,
      truncated,
      truncationReasons,
      durationMs: Number((nowMs() - startMs).toFixed(2)),
    };

    if (includeEphemeralRaw) {
      report.ephemeralRawById = Object.assign({}, ephemeralRawById);
    }

    if (o.paginate === true || o.section) {
      const pageOpts = {
        limit: o.pageLimit != null ? o.pageLimit : o.limit,
        cursor: o.cursor,
        maxBytes: o.pageMaxBytes != null ? o.pageMaxBytes : o.maxBytesPage,
      };
      const sec = String(o.section || 'all').toLowerCase();
      if (sec === 'endpoints') report.page = formatReconPage(endpoints, pageOpts);
      else if (sec === 'secrets') report.page = formatReconPage(secrets, pageOpts);
      else if (sec === 'publicbydesign' || sec === 'public') report.page = formatReconPage(publicByDesign, pageOpts);
      else if (sec === 'buckets') report.page = formatReconPage(buckets, pageOpts);
      else if (sec === 'technologies' || sec === 'tech') report.page = formatReconPage(techRes.technologies, pageOpts);
    }

    return report;
  }

  // Convenience single-source analyzer compatible with run-eval.js optional hook
  function analyzeSource(text, options) {
    const ep = scanEndpoints(text, options);
    const sec = scanSecrets(text, options);
    const b = scanBuckets([{ text, filename: options && options.filename }], options);
    const truncated = ep.truncated || sec.truncated || b.truncated;
    const truncationReasons = [];
    for (const r of ep.truncationReasons) pushUnique(truncationReasons, r);
    for (const r of sec.truncationReasons) pushUnique(truncationReasons, r);
    for (const r of b.truncationReasons) pushUnique(truncationReasons, r);
    const out = {
      endpoints: ep.endpoints,
      sourceMappingURL: ep.sourceMappingURL,
      secrets: sec.secrets,
      publicByDesign: sec.publicByDesign,
      buckets: b.buckets,
      truncated,
      truncationReasons,
    };
    if (options && options.includeEphemeralRaw === true && sec.ephemeralRawById) {
      out.ephemeralRawById = sec.ephemeralRawById;
    }
    return out;
  }

  return Object.freeze({
    DEFAULTS,
    scanEndpoints,
    scanSecrets,
    scanBuckets,
    detectTech,
    sanitizeCsvCell,
    formatCsvRow,
    exportReconCsv,
    formatReconPage,
    buildReconReport,
    analyzeSource,
    shannonEntropy,
  });
});
