'use strict';
// guards.js -- Fail-closed security boundary for oub Cookie (Standalone + Optional Hub Mode).
// Universal module: works in MV3 Service Worker (importScripts) and Node.js unit tests (require).
// Zero external dependencies, pure ASCII.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.OubGuards = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  // Hardcoded personal, financial, auth-provider, AI-provider, code/registry, messaging,
  // loopback/private, and bounty-platform hosts.
  // NEVER allowed in scope, NEVER touched for cookies/storage/DOM driving, even when freeBrowse=true.
  const PROTECTED_HOSTS = Object.freeze([
    'localhost', '127.0.0.1', '::1', '0.0.0.0', '::',
    // Bounty platforms
    'yeswehack.com', 'bugcrowd.com', 'hackerone.com', 'intigriti.com', 'immunefi.com',
    'synack.com', 'hackenproof.com', 'huntr.dev', 'cantina.xyz', 'code4rena.com', 'sherlock.xyz',
    // Mail & personal identity
    'accounts.google.com', 'mail.google.com', 'google.com', 'gmail.com',
    'outlook.com', 'live.com', 'microsoft.com', 'login.microsoftonline.com',
    'apple.com', 'icloud.com', 'proton.me', 'protonmail.com', 'yahoo.com',
    'okta.com', 'auth0.com',
    // Code, package registries & secret vaults
    'github.com', 'gitlab.com', 'bitbucket.org', 'npmjs.com', 'pypi.org',
    '1password.com', 'bitwarden.com', 'lastpass.com', 'dashlane.com', 'keepass.info',
    // AI & messaging
    'claude.ai', 'anthropic.com', 'chatgpt.com', 'openai.com', 'openrouter.ai', 'deepseek.com',
    'discord.com', 'slack.com', 'telegram.org', 'web.whatsapp.com',
    // Payments & crypto exchanges
    'paypal.com', 'stripe.com', 'wise.com', 'coinbase.com', 'binance.com', 'kraken.com',
  ]);
  const PROTECTED_SET = new Set(PROTECTED_HOSTS);

  // Explicit READ-ONLY exception for reading bounty program policies/scopes only.
  // ZERO cookie capture/export/edit, ZERO clicks/fills/eval/uploads/session ops.
  const READ_ONLY_PLATFORM_HOSTS = Object.freeze([
    'yeswehack.com', 'bugcrowd.com', 'hackerone.com', 'intigriti.com', 'immunefi.com',
    'synack.com', 'hackenproof.com', 'huntr.dev', 'cantina.xyz', 'code4rena.com', 'sherlock.xyz',
  ]);
  const READ_ONLY_PLATFORM_SET = new Set(READ_ONLY_PLATFORM_HOSTS);
  const READ_ONLY_PLATFORM_OPS = new Set([
    'observe', 'snapshot', 'read', 'text', 'screenshot', 'wait', 'navigate',
    'tab-new', 'tab-select', 'tabs-list',
  ]);

  // Common multi-part public suffixes that must never be wildcard-scoped (e.g. *.co.uk).
  const PUBLIC_SUFFIX_2 = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.tr', 'org.tr', 'net.tr', 'gov.tr',
    'com.au', 'net.au', 'co.jp', 'co.kr', 'com.br', 'com.cn', 'co.in', 'com.sg',
  ]);

  const MCP_MODES = new Set(['read-only', 'ask', 'balanced', 'auto']);

  const ADMIN_POLICY_OPS = new Set([
    'set-scope', 'freebrowse', 'switch-target', 'resume', 'set-policy',
  ]);

  const DRIVE_READ_OPS = new Set([
    'observe', 'snapshot', 'read', 'text', 'screenshot', 'wait',
    'network', 'network-get', 'confirm-request', 'lineage', 'console', 'sources', 'jwt', 'tabs-list', 'tab-select', 'recon',
    'handover', 'captcha-detect',
  ]);

  const EXPLICIT_SCOPE_ONLY_OPS = new Set(['recon']);

  const DRIVE_WRITE_OPS = new Set([
    'click', 'type', 'fill', 'select', 'press', 'drag', 'rightclick', 'navigate',
    'js', 'trusted-click', 'trusted-type', 'clear',
  ]);

  const DRIVE_ACTIVE_OPS = new Set([
    ...DRIVE_WRITE_OPS,
    'hover', 'scroll', 'focus', 'check', 'uncheck', 'back', 'forward', 'reload',
    'batch', 'file-upload', 'dialog', 'resize', 'pdf', 'hud', 'mail',
    'tab-new', 'tab-close', 'sms', 'captcha-solve',
  ]);

  const SESSION_OPS = new Set([
    'save', 'session-save', 'logout', 'session-logout', 'switch', 'session-switch',
    'autofill', 'session-autofill', 'restore-history', 'mail-tab', 'export-auth',
    'live-cookies', 'cookie-set', 'cookie-delete', 'clear-session',
    'capture-prelogin', 'check-invalidation', 'set-account', 'session-creds-for-host',
  ]);

  const ALWAYS_CONFIRM_OPS = new Set(['js']);
  const NON_PANEL_CONFIRM_OPS = new Set(['file-upload']);
  const BALANCED_CONFIRM_OPS = new Set([
    'trusted-click', 'dialog', 'pdf', 'tab-close', 'captcha-solve',
    'switch', 'session-switch', 'logout', 'session-logout', 'restore-history',
    'cookie-set', 'cookie-delete',
  ]);

  function normalizeHost(raw) {
    let s = String(raw || '').trim().toLowerCase();
    if (!s) return '';
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
      try { s = new URL(s).hostname.toLowerCase(); } catch { return ''; }
    } else {
      s = s.replace(/\/.*$/, '').replace(/[?#].*$/, '');
    }
    if (s.startsWith('[')) {
      const end = s.indexOf(']');
      if (end > 0) s = s.slice(1, end);
      else s = s.slice(1);
    } else if (!s.includes('::') && s.indexOf(':') === s.lastIndexOf(':') && /:\d+$/.test(s)) {
      s = s.replace(/:\d+$/, '');
    }
    s = s.replace(/^\[|\]$/g, '').replace(/^\.+|\.+$/g, '');
    return s;
  }

  function isPrivateIpv4Octets(a, b, c = 0, d = 0) {
    if (a === 0 || a === 10 || a === 127) return true;                 // 0/8, 10/8, 127/8
    if (a === 100 && b >= 64 && b <= 127) return true;                 // 100.64.0.0/10 CGNAT
    if (a === 169 && b === 254) return true;                           // 169.254.0.0/16 IMDS / link-local
    if (a === 172 && b >= 16 && b <= 31) return true;                  // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 0 && c === 0) return true;                  // 192.0.0.0/24 IETF protocol
    if (a === 192 && b === 0 && c === 2) return true;                  // 192.0.2.0/24 TEST-NET-1
    if (a === 192 && b === 88 && c === 99) return true;                // 192.88.99.0/24 6to4 relay
    if (a === 192 && b === 168) return true;                           // 192.168.0.0/16 RFC1918
    if (a === 198 && (b === 18 || b === 19)) return true;              // 198.18.0.0/15 benchmark
    if (a === 198 && b === 51 && c === 100) return true;               // 198.51.100.0/24 TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true;                // 203.0.113.0/24 TEST-NET-3
    if (a >= 224 && a <= 239) return true;                             // 224.0.0.0/4 multicast
    if (a >= 240 && a <= 255) return true;                             // 240.0.0.0/4 reserved + 255.255.255.255
    return false;
  }

  function parseIpv6Hextets(raw) {
    let s = String(raw || '').trim().toLowerCase();
    if (!s || s.includes('%')) return null; // fail closed on empty or zone-id IPv6
    const dblCount = s.split('::').length - 1;
    if (dblCount > 1) return null;
    const parseSide = (part) => {
      if (!part) return [];
      const pieces = part.split(':');
      const out = [];
      for (let i = 0; i < pieces.length; i++) {
        const seg = pieces[i];
        if (!seg) return null;
        if (seg.includes('.')) {
          if (i !== pieces.length - 1) return null;
          const v4 = seg.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
          if (!v4) return null;
          const octs = [Number(v4[1]), Number(v4[2]), Number(v4[3]), Number(v4[4])];
          if (octs.some((o) => o < 0 || o > 255)) return null;
          out.push((octs[0] << 8) | octs[1], (octs[2] << 8) | octs[3]);
        } else {
          if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
          out.push(parseInt(seg, 16));
        }
      }
      return out;
    };
    if (dblCount === 1) {
      const [leftStr, rightStr] = s.split('::');
      const left = parseSide(leftStr);
      const right = parseSide(rightStr);
      if (!left || !right) return null;
      const missing = 8 - left.length - right.length;
      if (missing < 1) return null;
      return left.concat(new Array(missing).fill(0), right);
    }
    const full = parseSide(s);
    if (!full || full.length !== 8) return null;
    return full;
  }

  function isSpecialIpv6Hextets(h) {
    if (!h || h.length !== 8) return true;
    // ::/128 (unspecified), ::1/128 (loopback), ::/96 (IPv4-compatible, incl. ::7f00:1)
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) return true;
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) return true;
    // ::ffff:0:0:0/96 (IPv4-translated IPv6)
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) return true;
    // 64:ff9b::/96 (NAT64 well-known prefix)
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) return true;
    // 64:ff9b:1::/48 (NAT64 local-use)
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) return true;
    // 100::/64 (discard-only)
    if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
    // 2001::/23 (IETF protocol assignments, incl. Teredo, Benchmarking, ORCHIDv2)
    if (h[0] === 0x2001 && h[1] <= 0x01ff) return true;
    // 2001:db8::/32 (documentation)
    if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
    // 2002::/16 (6to4)
    if (h[0] === 0x2002) return true;
    // fc00::/7 (unique local address)
    if ((h[0] & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (link-local)
    if ((h[0] & 0xffc0) === 0xfe80) return true;
    // ff00::/8 (multicast)
    if ((h[0] & 0xff00) === 0xff00) return true;
    return false;
  }

  function isPrivateOrLoopbackHost(host) {
    const h = normalizeHost(host);
    if (!h) return true;
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;

    // IPv6 literals (contain ':') - exact 8x16-bit hextet parsing (fail closed on malformed)
    if (h.includes(':')) {
      const hextets = parseIpv6Hextets(h);
      if (!hextets) return true;
      return isSpecialIpv6Hextets(hextets);
    }

    // Standard dotted IPv4
    const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      const a = Number(v4[1]);
      const b = Number(v4[2]);
      const c = Number(v4[3]);
      const d = Number(v4[4]);
      if (a > 255 || b > 255 || c > 255 || d > 255) return true;
      return isPrivateIpv4Octets(a, b, c, d);
    }

    // Alternative integer / hex / octal / short IPv4 forms (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 127.1)
    if (/^(?:0x[0-9a-f]+|\d+)$/i.test(h)) return true;
    if (/^(?:0x[0-9a-f]+|0[0-7]*|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]*|\d+)){0,3}$/i.test(h)) return true;

    return false;
  }

  // Backward-compatible alias
  const isPrivateOrLocalIp = isPrivateOrLoopbackHost;

  function isProtectedHost(rawHost) {
    const h = normalizeHost(rawHost);
    if (!h) return true;
    if (isPrivateOrLoopbackHost(h)) return true;
    if (PROTECTED_SET.has(h)) return true;
    for (const p of PROTECTED_HOSTS) {
      if (p.includes('.') && h.endsWith('.' + p)) return true;
    }
    return false;
  }

  function isReadablePlatformHost(rawHost) {
    const h = normalizeHost(rawHost);
    if (!h) return false;
    if (READ_ONLY_PLATFORM_SET.has(h)) return true;
    for (const p of READ_ONLY_PLATFORM_HOSTS) {
      if (h.endsWith('.' + p)) return true;
    }
    return false;
  }

  // Validate a scope entry before adding it to manual allowlist.
  // Rejects protected hosts, private/loopback IPs, single-label TLDs, overly broad wildcards (*.com, *.co.uk), and invalid chars.
  function validateScopeEntry(raw) {
    let s = String(raw || '').trim().toLowerCase();
    if (!s) return { ok: false, error: 'Empty domain' };
    if (/^https?:\/\//i.test(s)) {
      try { s = new URL(s).hostname.toLowerCase(); } catch { return { ok: false, error: 'Invalid URL' }; }
    }
    s = s.replace(/\/.*$/, '').replace(/[?#].*$/, '');
    if (s.startsWith('[') || s.includes(':')) {
      const stripped = normalizeHost(s);
      if (isProtectedHost(stripped)) return { ok: false, error: 'Refused protected personal/platform host: ' + (stripped || s) };
      if (!s.includes('::') && /:\d+$/.test(s)) s = s.replace(/:\d+$/, '');
    }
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

  function isExplicitHostInScope(rawHost, scopeList) {
    const h = normalizeHost(rawHost);
    if (!h) return false;
    if (isProtectedHost(h)) return false;
    if (isReadablePlatformHost(h)) return false;
    if (!Array.isArray(scopeList) || !scopeList.length) return false;
    return isHostInScope(h, scopeList);
  }

  // Check whether nextHosts is a strict narrowing subset of currentHosts (safe without human escalation).
  function isScopeNarrowing(currentHosts, nextHosts, nextFreeBrowse) {
    if (nextFreeBrowse === true) return false;
    if (!Array.isArray(currentHosts) || !currentHosts.length) return false;
    if (!Array.isArray(nextHosts) || !nextHosts.length) return false;
    for (const raw of nextHosts) {
      const v = validateScopeEntry(raw);
      if (!v.ok) return false;
      const base = v.entry.startsWith('*.') ? v.entry.slice(2) : v.entry;
      if (!isHostInScope(base, currentHosts)) return false;
      if (v.entry.startsWith('*.') && !currentHosts.some((c) => {
        const cs = String(c || '').trim().toLowerCase();
        const cb = cs.startsWith('*.') ? cs.slice(2) : cs;
        return base === cb || base.endsWith('.' + cb);
      })) {
        return false;
      }
    }
    return true;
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
    return { ok: true, url: u.href, host: normalizeHost(u.hostname) };
  }

  // Single authoritative authorization gate for all extension actions.
  // Never trusts caller-supplied requireConfirm: false or un-ANDed allowContent: true.
  function authorizeAction(cfgIn, reqIn) {
    const cfg = cfgIn && typeof cfgIn === 'object' ? cfgIn : {};
    const req = reqIn && typeof reqIn === 'object' ? reqIn : {};
    const source = String(req.source || 'mcp').trim().toLowerCase();
    const isPanel = source === 'panel';
    const op = String(req.op || '').trim().toLowerCase();
    const policy = cfg.mcpPolicy && typeof cfg.mcpPolicy === 'object' ? cfg.mcpPolicy : {};
    const mode = MCP_MODES.has(policy.mode) ? policy.mode : 'balanced';
    const allowEval = policy.allowEval === true;
    const allowContent = Boolean(req.allowContent === true && policy.allowContent === true);
    const scopeHosts = Array.isArray(cfg.scopeHosts) ? cfg.scopeHosts : [];
    const freeBrowse = cfg.freeBrowse === true;

    const deny = (code, reason, extra = {}) => ({
      allow: false, needsConfirm: false, allowContent: false, code, reason, ...extra,
    });

    if (!op) return deny('UNKNOWN_OP', 'Missing action op');

    // 1. Human-only policy/target/resume controls.
    if (ADMIN_POLICY_OPS.has(op)) {
      if (!isPanel) {
        if (op === 'set-scope' && isScopeNarrowing(scopeHosts, req.scopeHosts, req.freeBrowse)) {
          return { allow: true, needsConfirm: false, allowContent: false, code: 'OK', reason: 'narrowed' };
        }
        return deny('HUMAN_APPROVAL_REQUIRED', 'Policy/target/resume op (' + op + ') requires human approval in Side Panel', { pendingApproval: true });
      }
      return { allow: true, needsConfirm: false, allowContent: false, code: 'OK', reason: 'panel' };
    }

    // 2. STOP / paused gate (survives reconnect/policy updates; only human panel resume clears it).
    if (cfg.paused === true && op !== 'tabs-list') {
      return deny('PAUSED', 'Paused (STOP is active); resume in Side Panel before driving');
    }

    const isReadOp = DRIVE_READ_OPS.has(op);
    const isDriveActive = DRIVE_ACTIVE_OPS.has(op);
    const isSessionOp = SESSION_OPS.has(op);

    // 3. Default-deny unknown op.
    if (!isReadOp && !isDriveActive && !isSessionOp) {
      return deny('UNKNOWN_OP', 'Unknown or disallowed action op: ' + op);
    }

    // 4. Policy mode gate for non-panel callers.
    if (!isPanel && mode === 'read-only' && (isDriveActive || isSessionOp)) {
      return deny('POLICY_READ_ONLY', 'MCP policy is read-only; write/session op "' + op + '" is blocked');
    }

    // 5. Eval gate: disabled by default and ALWAYS requires per-call human confirmation.
    if (op === 'js') {
      if (!allowEval) {
        return deny('EVAL_DISABLED', 'JS evaluation (op: js) is disabled by default; enable Allow Eval in Side Panel policy first');
      }
    }

    // 6. Validate URL / frameUrl / targetOrigin when supplied (tabs-list & set-account skip URL check).
    const checkHostAllowed = (rawHost, forSession) => {
      const h = normalizeHost(rawHost);
      if (!h) return { ok: false, code: 'INVALID_URL', reason: 'Missing or invalid host' };
      if (isProtectedHost(h)) {
        if (!forSession && isReadablePlatformHost(h) && READ_ONLY_PLATFORM_OPS.has(op)) {
          return { ok: true, readOnlyPlatform: true, host: h };
        }
        return {
          ok: false,
          code: 'PROTECTED_HOST',
          reason: isReadablePlatformHost(h)
            ? 'Scope Guard: ' + op + ' is blocked on bounty platform host (' + h + '); read-only observe/read/screenshot/navigate only'
            : 'Scope Guard: protected personal/platform/private host (' + h + ') is permanently blocked',
        };
      }
      if (isHostInScope(h, scopeHosts)) return { ok: true, host: h };
      if (!forSession && freeBrowse) return { ok: true, freeBrowse: true, host: h };
      return { ok: false, code: 'OUT_OF_SCOPE', reason: scopeGuardError(h, scopeHosts) };
    };

    const needsUrlCheck = op !== 'tabs-list' && op !== 'set-account';
    const requireExplicitScope = isSessionOp || EXPLICIT_SCOPE_ONLY_OPS.has(op);
    let hostForConfirm = '';
    if (needsUrlCheck) {
      const rawUrl = req.url || '';
      if (rawUrl) {
        const nav = validateNavUrl(rawUrl);
        if (!nav.ok) return deny('INVALID_URL', nav.error);
        const chk = checkHostAllowed(nav.host, requireExplicitScope);
        if (!chk.ok) return deny(chk.code, chk.reason);
        hostForConfirm = chk.host;
      } else if (req.host) {
        const chk = checkHostAllowed(req.host, requireExplicitScope);
        if (!chk.ok) return deny(chk.code, chk.reason);
        hostForConfirm = chk.host;
      } else {
        return deny('INVALID_URL', 'Action requires a valid http(s) url or host');
      }

      if (req.frameUrl) {
        const fn = validateNavUrl(req.frameUrl);
        if (!fn.ok) return deny('INVALID_FRAME_URL', 'Invalid frameUrl: ' + fn.error);
        const fchk = checkHostAllowed(fn.host, requireExplicitScope);
        if (!fchk.ok) return deny(fchk.code, 'Frame blocked: ' + fchk.reason);
      }

      if (req.targetOrigin) {
        const tn = validateNavUrl(req.targetOrigin);
        if (!tn.ok) return deny('INVALID_TARGET_ORIGIN', 'Invalid targetOrigin: ' + tn.error);
        const tchk = checkHostAllowed(tn.host, true);
        if (!tchk.ok) return deny(tchk.code, 'Target origin blocked: ' + tchk.reason);
      }
    }

    // 7. Batch sub-step validation.
    if (op === 'batch') {
      const steps = Array.isArray(req.steps) ? req.steps : [];
      if (!steps.length || steps.length > 15) {
        return deny('INVALID_BATCH', 'batch requires 1..15 steps');
      }
      for (const st of steps) {
        if (!st || typeof st !== 'object') return deny('INVALID_BATCH', 'invalid batch step');
        const sop = String(st.op || '').trim().toLowerCase();
        if (sop === 'js' || sop === 'trusted-click' || sop === 'trusted-type' || sop === 'file-upload') {
          return deny('DISALLOWED_BATCH_OP', sop + ' is not allowed inside batch (call directly)');
        }
        if (sop === 'navigate') {
          const nu = validateNavUrl(st.url);
          if (!nu.ok) return deny('INVALID_URL', nu.error);
          if (isProtectedHost(nu.host) || (!isHostInScope(nu.host, scopeHosts) && !freeBrowse)) {
            return deny(isProtectedHost(nu.host) ? 'PROTECTED_HOST' : 'OUT_OF_SCOPE', scopeGuardError(nu.host, scopeHosts));
          }
        }
      }
    }

    // 8. Confirmation gate (caller can NEVER suppress via requireConfirm: false).
    let needsConfirm = false;
    if (ALWAYS_CONFIRM_OPS.has(op)) {
      needsConfirm = true;
    } else if (!isPanel) {
      if (NON_PANEL_CONFIRM_OPS.has(op)) needsConfirm = true;
      else if (mode === 'ask' && (isDriveActive || isSessionOp)) needsConfirm = true;
      else if (mode === 'balanced' && BALANCED_CONFIRM_OPS.has(op)) needsConfirm = true;
      else if (req.requireConfirm === true) needsConfirm = true;
    } else if (req.requireConfirm === true) {
      needsConfirm = true;
    }

    return {
      allow: true,
      needsConfirm,
      allowContent,
      host: hostForConfirm,
      mode,
      code: 'OK',
      reason: 'allowed',
    };
  }

  // Redact secrets/tokens/cookies in strictly linear O(N) time before ANY text leaves.
  const SENSITIVE_JSON_KEY_RE = /"(?:password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apiKey|session_id|sessionId|cookie|authorization|csrf|xsrf)"[ \t\r\n]*:[ \t\r\n]*"/gi;
  const AUTH_SCHEME_RE = /\b(Bearer|Basic|Token)[ \t]+[A-Za-z0-9._~+/=-]{12,}/gi;
  const API_TOKEN_RE = /\b(sk-or-v1-[A-Za-z0-9_-]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})\b/g;
  const HEADER_SECRET_RE = /(^|\r?\n)[ \t]*(cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|csrf-token|x-qmux-token)[ \t]*:[ \t]*[^\r\n]+/gi;

  function maskPemBlocks(s) {
    if (!s.includes('-----BEGIN ')) return s;
    let out = '';
    let pos = 0;
    const n = s.length;
    while (pos < n) {
      const idx = s.indexOf('-----BEGIN ', pos);
      if (idx === -1) { out += s.slice(pos); break; }
      out += s.slice(pos, idx);
      const hdrEnd = s.indexOf('-----', idx + 11);
      if (hdrEnd === -1) { out += '***REDACTED_KEY***'; break; }
      const label = s.slice(idx + 11, hdrEnd);
      if (!/^[A-Z0-9 ]*PRIVATE KEY$/.test(label)) {
        out += s.slice(idx, hdrEnd + 5);
        pos = hdrEnd + 5;
        continue;
      }
      const endStart = s.indexOf('-----END ', hdrEnd + 5);
      if (endStart === -1) {
        // Truncated PEM private key hitting EOF: mask through EOF
        out += '***REDACTED_KEY***';
        break;
      }
      const endClose = s.indexOf('-----', endStart + 9);
      if (endClose === -1) {
        out += '***REDACTED_KEY***';
        break;
      }
      out += '***REDACTED_KEY***';
      pos = endClose + 5;
    }
    return out;
  }

  function isJwtChar(code) {
    return (code >= 65 && code <= 90) || (code >= 97 && code <= 122)
      || (code >= 48 && code <= 57) || code === 95 || code === 45; // A-Z a-z 0-9 _ -
  }

  function maskJwtTokens(s) {
    if (!s.includes('eyJ') || !s.includes('.')) return s;
    let out = '';
    let pos = 0;
    const n = s.length;
    while (pos < n) {
      const idx = s.indexOf('eyJ', pos);
      if (idx === -1) { out += s.slice(pos); break; }
      if (idx > 0 && isJwtChar(s.charCodeAt(idx - 1))) {
        out += s.slice(pos, idx + 3);
        pos = idx + 3;
        continue;
      }
      let p = idx + 3;
      while (p < n && isJwtChar(s.charCodeAt(p))) p++;
      if (p - idx >= 11 && p < n && s.charCodeAt(p) === 46) {
        const dot1 = p;
        p++;
        while (p < n && isJwtChar(s.charCodeAt(p))) p++;
        if (p - (dot1 + 1) >= 8 && p < n && s.charCodeAt(p) === 46) {
          const dot2 = p;
          p++;
          while (p < n && isJwtChar(s.charCodeAt(p))) p++;
          if (p - (dot2 + 1) >= 4) {
            out += s.slice(pos, idx) + '***REDACTED_JWT***';
            pos = p;
            continue;
          }
        }
      }
      out += s.slice(pos, p > idx ? p : idx + 3);
      pos = p > idx ? p : idx + 3;
    }
    return out;
  }

  function maskJsonSecretKeys(s) {
    if (!s.includes('"') || !s.includes(':')) return s;
    SENSITIVE_JSON_KEY_RE.lastIndex = 0;
    let out = '';
    let pos = 0;
    const n = s.length;
    let m;
    while ((m = SENSITIVE_JSON_KEY_RE.exec(s)) !== null) {
      const start = m.index;
      if (start < pos) continue;
      const valStart = start + m[0].length;
      out += s.slice(pos, valStart) + '***REDACTED***';
      let p = valStart;
      let closed = false;
      while (p < n) {
        const ch = s.charCodeAt(p);
        if (ch === 92 && p + 1 < n) { p += 2; continue; } // escaped char
        if (ch === 34) { closed = true; p++; break; }      // closing quote
        p++;
      }
      if (closed) out += '"';
      pos = p;
      SENSITIVE_JSON_KEY_RE.lastIndex = p;
    }
    out += s.slice(pos);
    return out;
  }

  function redactSecrets(input, maxLen = 16000) {
    let s = String(input == null ? '' : input);
    if (!s) return '';
    s = maskPemBlocks(s);
    s = maskJwtTokens(s);
    if (/bearer|basic|token/i.test(s)) {
      AUTH_SCHEME_RE.lastIndex = 0;
      s = s.replace(AUTH_SCHEME_RE, '$1 ***REDACTED***');
    }
    if (s.includes('sk-') || s.includes('ghp_') || s.includes('gho_') || s.includes('AKIA') || s.includes('AIza')) {
      API_TOKEN_RE.lastIndex = 0;
      s = s.replace(API_TOKEN_RE, '***REDACTED_TOKEN***');
    }
    if (s.includes(':')) {
      HEADER_SECRET_RE.lastIndex = 0;
      s = s.replace(HEADER_SECRET_RE, '$1$2: ***REDACTED***');
      s = maskJsonSecretKeys(s);
    }
    return s.length > maxLen ? s.slice(0, maxLen) + '...[truncated]' : s;
  }

  // Destructive or financial click protection (blocks accidental harm even inside authorized scope).
  const DESTRUCTIVE_CLICK_RE = /\b(delete\s+(?:my\s+)?account|remove\s+(?:my\s+)?account|close\s+(?:my\s+)?account|deactivate\s+(?:my\s+)?account|delete\s+(?:org|organization|workspace|team|project|all|repository|repo|database|cluster|bucket)|erase\s+(?:all|account|data|workspace|org|organization|project)|wipe\s+all|purge\s+all|reset\s+all|factory\s+reset|permanently\s+delete|confirm\s+delete|destroy\s+(?:all|workspace|account|cluster|database|project)|terminate\s+account|confirm\s+purchase|place\s+order|complete\s+order|buy\s+now|checkout|pay\s+now|send\s+payment|wire\s+transfer|transfer\s+(?:funds|money|ownership)|withdraw\s+all|revoke\s+all|cancel\s+subscription|drop\s+(?:table|database|schema|collection|all))\b/i;

  function isDestructiveClickLabel(label) {
    return DESTRUCTIVE_CLICK_RE.test(String(label || ''));
  }

  // Sliding-window rate fuse factory to prevent accidental loops/DoS on in-scope targets.
  function createRateFuse(opts = {}) {
    const windowMs = opts.windowMs || 10_000;
    const maxWrites = opts.maxWrites || 25;
    const maxNavs = opts.maxNavs || 8;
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
        if ((op === 'navigate' || op === 'tab-new') && navs.length >= maxNavs) {
          return 'Rate fuse tripped: max ' + maxNavs + ' navigations per ' + Math.round(windowMs / 1000) + 's (safety throttle)';
        }
        writes.push(now);
        if (op === 'navigate' || op === 'tab-new') navs.push(now);
        return null;
      },
      reset() { writes.length = 0; navs.length = 0; },
    };
  }

  return {
    PROTECTED_HOSTS,
    READ_ONLY_PLATFORM_HOSTS,
    READ_ONLY_PLATFORM_OPS,
    DRIVE_READ_OPS,
    DRIVE_WRITE_OPS,
    DRIVE_ACTIVE_OPS,
    SESSION_OPS,
    ADMIN_POLICY_OPS,
    BALANCED_CONFIRM_OPS,
    DESTRUCTIVE_CLICK_RE,
    normalizeHost,
    isPrivateOrLoopbackHost,
    isPrivateOrLocalIp,
    isProtectedHost,
    isReadablePlatformHost,
    validateScopeEntry,
    isHostInScope,
    isExplicitHostInScope,
    isScopeNarrowing,
    scopeGuardError,
    isSafeLocalHubUrl,
    validateAiBaseUrl,
    validateNavUrl,
    authorizeAction,
    redactSecrets,
    isDestructiveClickLabel,
    createRateFuse,
  };
});
