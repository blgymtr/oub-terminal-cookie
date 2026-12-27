// Redaction: masks credentials before anything is shown, saved as evidence or sent to the Mac.
//   - header values: Authorization / Proxy-Authorization (scheme kept), Cookie and Set-Cookie
//     (cookie names kept), X-Api-Key, X-Auth-Token, X-CSRF-Token and similar
//   - anywhere in text: JWTs (eyJ...) and well-known key formats (oc_sk_, sk-, sk_live_ / rk_live_,
//     AKIA, ghp_, AIza)
//   - anywhere in text: the values of secret-shaped query parameters (?token=, &api_key=, ;sid= ...)
//   - anywhere in text: the id of a CDP debugger URL ws://host:port/devtools/(browser|page)/<id>
//     (stage 22.1a)
//   - anywhere in text: Slack (xox?-), GitLab (glpat-), SendGrid (SG.), npm (npm_) and Hugging Face
//     (hf_) tokens (stage 25.1)
//   - anywhere in text: the KNOWN secrets of the active target (stage 25.1, src/secrets.js): exact
//     values from its headers.json / tokens.json, held in hub memory only (setKnownSecrets)
// A JWT is found anywhere, not only at a word start: in URLs and logs it is often glued to other
// text (Bearer%20eyJ..., %22eyJ..., xeyJ...). The other key formats need a word start or a
// percent-escape (%20ghp_...) in front, so ordinary words that merely contain a prefix stay.
// The mask is ASCII so it survives every terminal and file.
export const MASK = '****';

const SECRET_HEADERS = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie',
  'x-api-key', 'api-key', 'x-auth-token', 'x-access-token', 'x-csrf-token', 'x-xsrf-token',
  'x-amz-security-token', 'x-goog-api-key',
]);

// A word start, or right after a percent-escape such as %20 or %3D.
const START = '(?:\\b|(?<=%[0-9A-Fa-f]{2}))';
const atStart = (body, flags = 'g') => new RegExp(`${START}${body}`, flags);

// Token-shaped secrets that may appear anywhere (URLs, JSON bodies, logs).
// The JWT: a header segment of eyJ ('{"' in base64url) plus at least 5 characters, a payload segment
// of at least 5 and a signature segment (may be empty: alg none), base64url and dot-separated; no
// word boundary needed.
const isB64UrlChar = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95;

// Linear O(N) JWT scanner (preserves matching glued prefixes like xeyJ... or %20eyJ...).
function maskJwtsLinear(input) {
  const s = String(input ?? '');
  if (!s.includes('eyJ') || !s.includes('.')) return s;
  let out = '';
  let last = 0;
  let pos = 0;
  while (pos < s.length) {
    const idx = s.indexOf('eyJ', pos);
    if (idx < 0) break;
    let i = idx + 3;
    const hMax = Math.min(s.length, idx + 4096);
    while (i < hMax && isB64UrlChar(s.charCodeAt(i))) i++;
    if (i - idx < 8 || i >= s.length || s.charCodeAt(i) !== 46) {
      pos = i > idx + 3 ? i : idx + 3;
      continue;
    }
    const pStart = i + 1;
    let j = pStart;
    const pMax = Math.min(s.length, pStart + 16384);
    while (j < pMax && isB64UrlChar(s.charCodeAt(j))) j++;
    if (j - pStart < 5 || j >= s.length || s.charCodeAt(j) !== 46) {
      pos = j > pStart ? j : pStart;
      continue;
    }
    const sigStart = j + 1;
    let k = sigStart;
    const sigMax = Math.min(s.length, sigStart + 4096);
    while (k < sigMax && isB64UrlChar(s.charCodeAt(k))) k++;
    out += s.slice(last, idx) + MASK;
    last = k;
    pos = k;
  }
  return last === 0 ? s : out + s.slice(last);
}

const KEY_PATTERNS = [
  { hint: 'oc_sk_', re: atStart('oc_sk_[A-Za-z0-9_-]{8,}') },
  { hint: 'sk-', re: atStart('sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}') },
  { hint: '_live_', re: atStart('(?:sk|rk)_live_[0-9A-Za-z]{10,}') },
  { hint: '_test_', re: atStart('(?:sk|rk)_test_[0-9A-Za-z]{10,}') },
  { hint: 'AKIA', re: atStart('AKIA[0-9A-Z]{16}\\b') },
  { hint: 'ASIA', re: atStart('ASIA[0-9A-Z]{16}\\b') },
  { hint: 'gh', re: atStart('gh[pousr]_[A-Za-z0-9]{30,}\\b') },
  { hint: 'AIza', re: atStart('AIza[0-9A-Za-z_-]{35}\\b') },
  { hint: 'xox', re: atStart('xox[baprs]-[0-9A-Za-z-]{20,}') },
  { hint: 'glpat-', re: atStart('glpat-[0-9A-Za-z_-]{20,}') },
  { hint: 'SG.', re: atStart('SG\\.[0-9A-Za-z_-]{22}\\.[0-9A-Za-z_-]{43}(?![0-9A-Za-z_-])') },
  { hint: 'npm_', re: atStart('npm_[0-9A-Za-z]{36}(?![0-9A-Za-z])') },
  { hint: 'hf_', re: atStart('hf_[0-9A-Za-z]{34}(?![0-9A-Za-z])') },
];

// True when text holds one of the key formats above (the strict patterns).
export const hasKeyPattern = (text) => {
  const s = String(text ?? '');
  if (maskJwtsLinear(s) !== s) return true;
  return KEY_PATTERNS.some(({ hint, re }) => s.includes(hint) && s.search(re) >= 0);
};

// Stage 25.1: the well-known key prefixes of PATTERNS, for checks that refuse even a short or odd
// key (config roles, hooks, model rows: fleet.js looksLikeKey): a prefix at a word start and at least
// 8 letters or digits after it.
export const KEY_PREFIXES = Object.freeze(['oc_sk_', '(?:sk|pk|rk)[-_](?:proj-|ant-|live_|test_)?', 'gh[pousr]_', 'github_pat_',
  'xox[abposr]-', 'glpat-', 'SG\\.', 'npm_', 'hf_', 'AKIA', 'ASIA', 'AIza']);
const KEY_PREFIX_RE = new RegExp(`(?:^|[^A-Za-z0-9])(?:${KEY_PREFIXES.join('|')})[A-Za-z0-9]{8}`);
export const hasKeyPrefix = (text) => KEY_PREFIX_RE.test(String(text ?? ''));

// ---------------------------------------------------------------- known secrets (stage 25.1)
// The active target's own secret values (src/secrets.js collects them from headers.json and
// tokens.json on every target change). Hub memory only: never on the wire, never logged, never
// written. Every exact occurrence is masked, longest first, before any other rule runs, so every
// caller of redactText / redactTokens (and interlock unmasked()) sees them.
export const KNOWN_MIN = 16;
export const KNOWN_MAX = 64;
let knownRe = null;
let knownCount = 0;
const escRe = (v) => v.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');

// list: strings; only those of KNOWN_MIN or more characters count (and not a run of mask stars),
// duplicates once, the first KNOWN_MAX kept. An empty or missing list clears the set.
export function setKnownSecrets(list) {
  const vals = [];
  for (const v of Array.isArray(list) ? list : []) {
    if (typeof v !== 'string' || v.length < KNOWN_MIN || /^\**$/.test(v) || vals.includes(v)) continue;
    vals.push(v);
    if (vals.length >= KNOWN_MAX) break;
  }
  vals.sort((a, b) => b.length - a.length);
  knownCount = vals.length;
  knownRe = vals.length ? new RegExp(vals.map(escRe).join('|'), 'g') : null;
  return knownCount;
}
export const clearKnownSecrets = () => { setKnownSecrets([]); };
export const knownSecretCount = () => knownCount;

// Every known secret in text -> MASK (text unchanged when the set is empty).
export function maskKnown(text) {
  const s = String(text);
  return knownRe ? s.replace(knownRe, MASK) : s;
}

// Stage 29.4: mask a caller-supplied list of secret values without changing the global active-target
// known-secret set (used by target-delete's lesson builder, which runs on a non-active target).
export function maskValues(text, values) {
  const s = String(text ?? '');
  const vals = [];
  for (const v of Array.isArray(values) ? values : []) {
    if (typeof v !== 'string' || v.length < KNOWN_MIN || /^\**$/.test(v) || vals.includes(v)) continue;
    vals.push(v);
    if (vals.length >= KNOWN_MAX) break;
  }
  if (!vals.length) return s;
  vals.sort((a, b) => b.length - a.length);
  const re = new RegExp(vals.map(escRe).join('|'), 'g');
  return s.replace(re, MASK);
}

// Secret-shaped query parameters: the name right after ? & or ; (or their escapes %3F %26 %3B),
// then = (or %3D); the value runs to the next & (or %26), whitespace, #, or quote.
const SECRET_PARAMS = ['access_token', 'id_token', 'refresh_token', 'token', 'jwt', 'api_key', 'apikey',
  'key', 'secret', 'client_secret', 'password', 'passwd', 'pwd', 'auth', 'session', 'sessionid', 'sid',
  'sig', 'signature', 'code'];
const SECRET_PARAM_SET = new Set(SECRET_PARAMS);
const SECRET_PARAM_PREFIX_RE = /((?:[?&;]|%3[Ff]|%26|%3[Bb])([A-Za-z_]{2,20})(?:=|%3[Dd]))/gi;

export function isSecretHeader(name) {
  return SECRET_HEADERS.has(String(name).trim().toLowerCase());
}

// Linear O(N) secret-shaped query parameter masking (?token=, &api_key=, ;sid= ...).
export function maskSecretParams(text) {
  const s = String(text ?? '');
  if (!s.includes('=') && !s.includes('%3d') && !s.includes('%3D')) return s;
  let out = '';
  let last = 0;
  SECRET_PARAM_PREFIX_RE.lastIndex = 0;
  let m;
  while ((m = SECRET_PARAM_PREFIX_RE.exec(s)) !== null) {
    const paramName = m[2].toLowerCase();
    if (!SECRET_PARAM_SET.has(paramName)) continue;
    const valStart = m.index + m[1].length;
    let valEnd = valStart;
    while (valEnd < s.length) {
      const ch = s.charCodeAt(valEnd);
      // Stop on &, whitespace, #, ", '
      if (ch === 38 || ch === 35 || ch === 34 || ch === 39 || ch <= 32) break;
      // Stop on %26
      if (ch === 37 && valEnd + 2 < s.length && s.charCodeAt(valEnd + 1) === 50 && s.charCodeAt(valEnd + 2) === 54) break;
      valEnd++;
    }
    if (valEnd > valStart) {
      out += s.slice(last, valStart) + MASK;
      last = valEnd;
      SECRET_PARAM_PREFIX_RE.lastIndex = valEnd;
    }
  }
  return last === 0 ? s : out + s.slice(last);
}

// Stage 22.1a (defence in depth): a CDP debugger WebSocket URL (ws://127.0.0.1:9222/devtools/browser/<id>,
// .../devtools/page/<id>) is full control of that browser; its id is masked wherever it shows up.
const DEVTOOLS_WS_RE = /(wss?:\/\/[^\s/"'<>]{1,300}\/devtools\/(?:browser|page)\/)[A-Za-z0-9._-]+/gi;

export function redactTokens(text) {
  let out = maskKnown(String(text ?? ''));
  out = maskJwtsLinear(out);
  for (const { hint, re } of KEY_PATTERNS) {
    if (out.includes(hint)) out = out.replace(re, MASK);
  }
  if (out.includes('/devtools/')) out = out.replace(DEVTOOLS_WS_RE, `$1${MASK}`);
  return maskSecretParams(out);
}

function maskCookies(value, setCookie) {
  if (setCookie) {
    // name=value; Path=/; HttpOnly -> name=****; Path=/; HttpOnly
    return value.replace(/^(\s*[^=;\s]+\s*=)[^;]*/, `$1${MASK}`);
  }
  return value.split(';').map((part) => {
    const i = part.indexOf('=');
    return i < 0 ? part : `${part.slice(0, i + 1)}${MASK}`;
  }).join(';');
}

// The masked form of one header value.
export function redactHeaderValue(name, value) {
  const n = String(name).trim().toLowerCase();
  const v = String(value);
  if (!SECRET_HEADERS.has(n)) return redactTokens(v);
  // Set-Cookie attributes stay, so a token there (Path=/cb?token=...) is masked too.
  if (n === 'cookie' || n === 'set-cookie') return redactTokens(maskCookies(v, n === 'set-cookie'));
  if (n === 'authorization' || n === 'proxy-authorization') {
    const m = /^(\s*[A-Za-z][A-Za-z0-9._-]*)\s+\S/.exec(v);
    if (m) return `${m[1]} ${MASK}`;
  }
  return MASK;
}

// A headers object ({ name: value | [values] }) with every secret masked. Returns a new object.
export function redactHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[k] = Array.isArray(v) ? v.map((x) => redactHeaderValue(k, x)) : redactHeaderValue(k, v);
  }
  return out;
}

// A secret header written inside a line: curl -H "Cookie: sid=...", "Authorization":"Bearer ...".
// The value runs to the next quote or the end of the line.
const INLINE_HEADER_RE = new RegExp(
  `\\b(${[...SECRET_HEADERS].sort((a, b) => b.length - a.length).join('|')})(["']?\\s*:\\s*["']?)([^"'\\r\\n]+)`, 'gi');

export function redactInlineHeaders(text) {
  const s = String(text);
  if (!s.includes(':') || !/(?:auth|cookie|key|token)/i.test(s)) return s;
  return s.replace(INLINE_HEADER_RE, (m, name, sep, value) => `${name}${sep}${redactHeaderValue(name, value)}`);
}

// Raw HTTP messages or any text: "Name: value" lines get header masking, all other lines token
// masking and inline secret-header masking.
export function redactText(text) {
  return maskKnown(text).split(/(\r?\n)/).map((line) => {
    if (line === '\n' || line === '\r\n') return line;
    const m = /^([A-Za-z0-9-]{1,64})(\s*:\s*)(.*)$/.exec(line);
    if (m && isSecretHeader(m[1])) return `${m[1]}${m[2]}${redactHeaderValue(m[1], m[3])}`;
    return redactInlineHeaders(redactTokens(line));
  }).join('');
}

// True when text still holds something redactText would mask, or a private key marker. The one rule
// behind interlock.js unmasked() and every module that cannot import interlock.js (fleet, approvals,
// policy); known secrets (stage 25.1) included.
const KEY_MARK_ONE = /BEGIN [A-Z ]*PRIVATE KEY/i;
const KEY_MARK_ALL = /BEGIN [A-Z ]*PRIVATE KEY/gi;
export function unmaskedText(text) {
  const s = String(text);
  return redactText(s) !== s || KEY_MARK_ONE.test(s);
}

// Masks text until redactText changes nothing (a few rounds at most); a private key marker left after
// the caller's block masking becomes MASK each round. trim: trim each round (fleet task texts).
export function maskUntilStable(text, { trim = false } = {}) {
  let s = String(text);
  for (let i = 0; i < 6; i++) {
    let next = redactText(s.replace(KEY_MARK_ALL, MASK));
    if (trim) next = next.trim();
    if (next === s) break;
    s = next;
  }
  return s;
}
