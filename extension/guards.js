'use strict';
// guards.js -- Fail-closed security boundary for oub Cookie (Standalone + Optional Hub Mode).
// Universal module: works in MV3 Service Worker (importScripts) and Node.js unit tests (require).
// Zero external dependencies, pure ASCII.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.OubGuards = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  // Hardcoded personal, financial, auth-provider, AI-provider, and bounty-platform hosts.
  // NEVER allowed in scope, NEVER touched for cookies/storage/DOM driving.
  const PROTECTED_HOSTS = Object.freeze([
    'localhost', '127.0.0.1', '::1', '0.0.0.0',
    // Bounty platforms
    'yeswehack.com', 'bugcrowd.com', 'hackerone.com', 'intigriti.com', 'immunefi.com', 'synack.com',
    // Mail & personal identity
    'accounts.google.com', 'mail.google.com', 'google.com', 'gmail.com',
    'outlook.com', 'live.com', 'microsoft.com', 'login.microsoftonline.com',
    'apple.com', 'icloud.com', 'proton.me', 'protonmail.com', 'yahoo.com',
    // Code & secret vaults
    'github.com', 'gitlab.com', 'bitbucket.org',
    '1password.com', 'bitwarden.com', 'lastpass.com', 'dashlane.com', 'keepass.info',
    // AI & messaging
    'claude.ai', 'anthropic.com', 'chatgpt.com', 'openai.com', 'openrouter.ai', 'deepseek.com',
    'discord.com', 'slack.com', 'telegram.org', 'web.whatsapp.com',
    // Payments & crypto exchanges
    'paypal.com', 'stripe.com', 'wise.com', 'coinbase.com', 'binance.com', 'kraken.com',
  ]);
  const PROTECTED_SET = new Set(PROTECTED_HOSTS);

  // Common multi-part public suffixes that must never be wildcard-scoped (e.g. *.co.uk).
  const PUBLIC_SUFFIX_2 = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.tr', 'org.tr', 'net.tr', 'gov.tr',
    'com.au', 'net.au', 'co.jp', 'co.kr', 'com.br', 'com.cn', 'co.in', 'com.sg',
  ]);

  function isPrivateOrLocalIp(host) {
    const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
    if (!h) return true;
    if (h === 'localhost' || h === '::1' || h === '::' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd') || h.endsWith('.local') || h.endsWith('.internal')) return true;
    if (/^127\./.test(h) || /^10\./.test(h) || /^0\./.test(h) || /^169\.254\./.test(h)) return true;
    if (/^192\.168\./.test(h)) return true;
    const m = h.match(/^172\.(\d+)\./);
    if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return true;
    return false;
  }

  function normalizeHost(raw) {
    let s = String(raw || '').trim().toLowerCase();
    if (!s) return '';
    if (/^https?:\/\//i.test(s)) {
      try { s = new URL(s).hostname.toLowerCase(); } catch { return ''; }
    }
    s = s.replace(/\/.*$/, '');
    if (!s.includes('::') && !s.startsWith('[')) s = s.replace(/:\d+$/, '');
    s = s.replace(/^\[|\]$/g, '').replace(/^\.+|\.+$/g, '');
    return s;
  }

  function isProtectedHost(rawHost) {
    const h = normalizeHost(rawHost);
    if (!h) return true;
    if (isPrivateOrLocalIp(h)) return true;
    if (PROTECTED_SET.has(h)) return true;
    for (const p of PROTECTED_HOSTS) {
      if (p.includes('.') && h.endsWith('.' + p)) return true;
    }
    return false;
  }

  // Validate a scope entry before adding it to manual allowlist.
  // Rejects protected hosts, single-label TLDs, overly broad wildcards (*.com, *.co.uk), and invalid chars.
  function validateScopeEntry(raw) {
    let s = String(raw || '').trim().toLowerCase();
    if (!s) return { ok: false, error: 'Empty domain' };
    if (/^https?:\/\//i.test(s)) {
      try { s = new URL(s).hostname.toLowerCase(); } catch { return { ok: false, error: 'Invalid URL' }; }
    }
    s = s.replace(/\/.*$/, '').replace(/:\d+$/, '');
    const wild = s.startsWith('*.');
    const base = wild ? s.slice(2) : s;
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(base)) {
      return { ok: false, error: 'Enter a valid domain (e.g. app.example.com or *.example.com)' };
    }
    if (wild && PUBLIC_SUFFIX_2.has(base)) {
      return { ok: false, error: 'Refused overly broad public suffix wildcard: *.' + base };
    }
    if (isProtectedHost(base)) {
      return { ok: false, error: 'Refused protected personal/platform host: ' + base };
    }
    return { ok: true, entry: wild ? '*.' + base : base };
  }

  // Fail-closed Scope Guard: returns true ONLY when host is non-protected AND explicitly matches allowlist.
  function isHostInScope(rawHost, scopeList) {
    const h = normalizeHost(rawHost);
    if (!h || isProtectedHost(h)) return false;
    if (!Array.isArray(scopeList) || !scopeList.length) return false;
    for (const raw of scopeList) {
      const s = String(raw || '').trim().toLowerCase();
      if (!s) continue;
      if (s.startsWith('*.')) {
        const base = s.slice(2);
        if (base && !PUBLIC_SUFFIX_2.has(base) && !isProtectedHost(base) && (h === base || h.endsWith('.' + base))) {
          return true;
        }
      } else if (!isProtectedHost(s) && (h === s || h.endsWith('.' + s))) {
        return true;
      }
    }
    return false;
  }

  function scopeGuardError(rawHost, scopeList) {
    const h = normalizeHost(rawHost);
    if (isProtectedHost(h)) return 'Scope Guard: protected personal/platform host (' + (h || 'unknown') + ') is permanently blocked';
    if (!Array.isArray(scopeList) || !scopeList.length) return 'Scope Guard: allowlist is empty -- add an authorized target domain in Vault > Scope first';
    return 'Scope Guard: ' + (h || 'host') + ' is outside your authorized scope allowlist';
  }

  // Validate optional local hub URL (strictly loopback 127.0.0.1 only).
  function isSafeLocalHubUrl(url) {
    return /^http:\/\/127\.0\.0\.1:(?:[1-9]\d{3,4})$/.test(String(url || '').trim().replace(/\/+$/, ''));
  }

  // Validate BYO-AI endpoint URL: must be HTTPS or loopback HTTP (127.0.0.1 / localhost).
  function validateAiBaseUrl(rawUrl) {
    const s = String(rawUrl || '').trim().replace(/\/+$/, '');
    if (!s) return { ok: false, error: 'AI Base URL is required' };
    let u;
    try { u = new URL(s); } catch { return { ok: false, error: 'Invalid AI Base URL' }; }
    const isLoop = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
    if (u.protocol === 'https:') return { ok: true, url: s };
    if (u.protocol === 'http:' && isLoop) return { ok: true, url: s };
    return { ok: false, error: 'AI Base URL must use https:// (or http://127.0.0.1 / localhost for local Ollama)' };
  }

  // Validate navigation URL: strictly http(s) only (blocks javascript:, data:, file:, chrome:).
  function validateNavUrl(rawUrl) {
    let u;
    try { u = new URL(String(rawUrl || '').trim()); } catch { return { ok: false, error: 'navigate requires a valid http(s) URL' }; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return { ok: false, error: 'Refused non-http(s) protocol: ' + u.protocol };
    }
    return { ok: true, url: u.href, host: u.hostname.toLowerCase() };
  }

  // Redact secrets/tokens/cookies before ANY text leaves to a user-configured AI provider or log.
  const SECRET_PATTERNS = [
    [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '***REDACTED_KEY***'],
    [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g, '***REDACTED_JWT***'],
    [/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{12,}/gi, '$1 ***REDACTED***'],
    [/\b(sk-or-v1-[A-Za-z0-9_-]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})\b/g, '***REDACTED_TOKEN***'],
    [/(^|\r?\n)\s*(cookie|set-cookie|authorization|x-api-key|x-auth-token|x-qmux-token)\s*:\s*[^\r\n]+/gi, '$1$2: ***REDACTED***'],
    [/("(?:password|passwd|secret|token|access_token|refresh_token|id_token|api_key|apiKey|session_id|sessionId|cookie)"\s*:\s*)"[^"]*"/gi, '$1"***REDACTED***"'],
  ];

  function redactSecrets(input, maxLen = 16000) {
    let s = String(input == null ? '' : input);
    for (const [re, rep] of SECRET_PATTERNS) s = s.replace(re, rep);
    return s.length > maxLen ? s.slice(0, maxLen) + '...[truncated]' : s;
  }

  // Destructive or financial click protection (blocks accidental harm even inside authorized scope).
  const DESTRUCTIVE_CLICK_RE = /\b(delete\s+(?:my\s+)?account|close\s+(?:my\s+)?account|deactivate\s+account|delete\s+(?:org|organization|workspace|team|project|all)|wipe\s+all|purge\s+all|permanently\s+delete|terminate\s+account|confirm\s+purchase|place\s+order|complete\s+order|pay\s+now|send\s+payment|wire\s+transfer|transfer\s+funds|withdraw\s+all|revoke\s+all)\b/i;

  function isDestructiveClickLabel(label) {
    return DESTRUCTIVE_CLICK_RE.test(String(label || ''));
  }

  // Sliding-window rate fuse factory to prevent accidental loops/DoS on in-scope targets.
  const DRIVE_WRITE_OPS = new Set(['click', 'type', 'select', 'press', 'drag', 'rightclick', 'navigate', 'js', 'trusted-click', 'trusted-type', 'clear']);

  function createRateFuse(opts = {}) {
    const windowMs = opts.windowMs || 10_000;
    const maxWrites = opts.maxWrites || 20;
    const maxNavs = opts.maxNavs || 6;
    const nowFn = opts.now || (() => Date.now());
    const writes = [];
    const navs = [];
    return {
      check(op) {
        if (!DRIVE_WRITE_OPS.has(op)) return null;
        const now = nowFn();
        while (writes.length && now - writes[0] > windowMs) writes.shift();
        while (navs.length && now - navs[0] > windowMs) navs.shift();
        if (writes.length >= maxWrites) {
          return 'Rate fuse tripped: max ' + maxWrites + ' browser actions per ' + Math.round(windowMs / 1000) + 's (safety throttle)';
        }
        if (op === 'navigate' && navs.length >= maxNavs) {
          return 'Rate fuse tripped: max ' + maxNavs + ' navigations per ' + Math.round(windowMs / 1000) + 's (safety throttle)';
        }
        writes.push(now);
        if (op === 'navigate') navs.push(now);
        return null;
      },
      reset() { writes.length = 0; navs.length = 0; },
    };
  }

  return {
    PROTECTED_HOSTS,
    DRIVE_WRITE_OPS,
    DESTRUCTIVE_CLICK_RE,
    normalizeHost,
    isPrivateOrLocalIp,
    isProtectedHost,
    validateScopeEntry,
    isHostInScope,
    scopeGuardError,
    isSafeLocalHubUrl,
    validateAiBaseUrl,
    validateNavUrl,
    redactSecrets,
    isDestructiveClickLabel,
    createRateFuse,
  };
});
