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
const JWT_RE = /eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g;
const PATTERNS = [
  JWT_RE,
  atStart('oc_sk_[A-Za-z0-9_-]{8,}'),
  atStart('sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}'),
  atStart('(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}'), // Stripe secret / restricted keys
  atStart('(?:AKIA|ASIA)[0-9A-Z]{16}\\b'),
  atStart('gh[pousr]_[A-Za-z0-9]{30,}\\b'),
  atStart('AIza[0-9A-Za-z_-]{35}\\b'),
  // Stage 25.1: realistic lengths, so ordinary words that merely start like a prefix stay.
  atStart('xox[baprs]-[0-9A-Za-z-]{20,}'),                                  // Slack
  atStart('glpat-[0-9A-Za-z_-]{20,}'),                                     // GitLab personal access token
  atStart('SG\\.[0-9A-Za-z_-]{22}\\.[0-9A-Za-z_-]{43}(?![0-9A-Za-z_-])'),     // SendGrid
  atStart('npm_[0-9A-Za-z]{36}(?![0-9A-Za-z])'),                            // npm access token
  atStart('hf_[0-9A-Za-z]{34}(?![0-9A-Za-z])'),                             // Hugging Face
];

// True when text holds one of the key formats above (the strict patterns).
export const hasKeyPattern = (text) => { const s = String(text ?? ''); return PATTERNS.some((re) => s.search(re) >= 0); };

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
const SECRET_PARAM_RE = new RegExp(
  `((?:[?&;]|%3[Ff]|%26|%3[Bb])(?:${SECRET_PARAMS.join('|')})(?:=|%3[Dd]))(?:(?!%26)[^&\\s#"'])+`, 'gi');

export function isSecretHeader(name) {
  return SECRET_HEADERS.has(String(name).trim().toLowerCase());
}

// Secret-shaped query parameters (?token=, &api_key=, ;sid= ...) with their values masked.
export function maskSecretParams(text) {
  return String(text).replace(SECRET_PARAM_RE, `$1${MASK}`);
}

// Stage 22.1a (defence in depth): a CDP debugger WebSocket URL (ws://127.0.0.1:9222/devtools/browser/<id>,
// .../devtools/page/<id>) is full control of that browser; its id is masked wherever it shows up.
const DEVTOOLS_WS_RE = /(wss?:\/\/[^\s/"'<>]{1,300}\/devtools\/(?:browser|page)\/)[A-Za-z0-9._-]+/gi;

export function redactTokens(text) {
  let out = maskKnown(text);
  for (const re of PATTERNS) out = out.replace(re, MASK);
  out = out.replace(DEVTOOLS_WS_RE, `$1${MASK}`);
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
  return String(text).replace(INLINE_HEADER_RE, (m, name, sep, value) => `${name}${sep}${redactHeaderValue(name, value)}`);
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
