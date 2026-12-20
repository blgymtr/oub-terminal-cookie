'use strict';
// agent-tools.js -- oub Cookie v2.1 local MCP tool executor (66 iChat-parity tools).
// Runs inside the MV3 Service Worker against the user's real Chrome session.
// Fail-closed: every URL/tab is checked against Scope Guard + PROTECTED_HOSTS; secrets are redacted.
// Universal module: exports pure helpers for Node unit tests.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.OubAgentTools = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  const STATE_KEY = 'oubAgentState';
  const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
  const ASSET_EXT = /\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|mp4|mp3|map)(\?|$)/i;

  // ---------- Pure helpers (unit-tested) ----------
  function normalizeBody(text) {
    return String(text == null ? '' : text)
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<uuid>')
      .replace(/\b[0-9a-f]{16,}\b/gi, '<hex>')
      .replace(/\d+/g, '#')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 1200);
  }

  function summarizeSweep(results, opts) {
    const list = Array.isArray(results) ? results : [];
    const maxGroups = (opts && opts.maxGroups) || 25;
    const groups = new Map();
    for (let i = 0; i < list.length; i++) {
      const r = list[i] || {};
      if (r.error) {
        const k = 'ERR|' + String(r.error).slice(0, 80);
        if (!groups.has(k)) groups.set(k, { key: k, status: 0, error: String(r.error).slice(0, 160), count: 0, indexes: [] });
        const g = groups.get(k); g.count++; if (g.indexes.length < 40) g.indexes.push(i);
        continue;
      }
      const norm = normalizeBody(r.snippet || '');
      const key = String(r.status || 0) + '|' + norm;
      if (!groups.has(key)) {
        groups.set(key, {
          key: String(r.status || 0) + '|' + (norm.slice(0, 48) || '(empty)'),
          status: Number(r.status) || 0,
          count: 0,
          indexes: [],
          sample: String(r.snippet || '').slice(0, 240),
          sampleUrl: r.url || '',
        });
      }
      const g = groups.get(key);
      g.count++;
      if (g.indexes.length < 40) g.indexes.push(i);
    }
    const out = [...groups.values()].sort((a, b) => b.count - a.count);
    return {
      total: list.length,
      distinct: out.length,
      groups: out.slice(0, maxGroups),
      grouped: out.length > maxGroups ? out.length - maxGroups : 0,
    };
  }

  function diffMatrix(rows) {
    const list = Array.isArray(rows) ? rows : [];
    if (!list.length) return { baseline: null, rows: [], differing: 0 };
    const base = list[0];
    const baseNorm = normalizeBody(base.snippet || '');
    const out = list.map((r, i) => {
      const norm = normalizeBody(r.snippet || '');
      const differs = i === 0 ? false : (
        Number(r.status) !== Number(base.status) ||
        norm !== baseNorm ||
        (r.error ? true : false) !== (base.error ? true : false)
      );
      return {
        identity: r.identity || ('identity-' + i),
        status: r.ok === false || r.error ? 0 : Number(r.status) || 0,
        len: Number(r.len) || 0,
        differsFromBaseline: differs,
        bodyHash: r.bodyHash || '',
        error: r.error || undefined,
        snippet: String(r.snippet || '').slice(0, 220),
      };
    });
    return { baseline: out[0] ? out[0].identity : null, rows: out, differing: out.filter((r) => r.differsFromBaseline).length };
  }

  function inspectRepro(steps, opts) {
    const o = opts || {};
    const scope = Array.isArray(o.scopeHosts) ? o.scopeHosts : [];
    const owned = Array.isArray(o.owned) ? o.owned.map(String) : [];
    const allowWrites = !!o.allowMutatingHttp;
    const defects = [];
    const list = Array.isArray(steps) ? steps : [];
    if (!list.length) defects.push('repro has no steps: record http/browser steps with report_finding');
    let httpCount = 0;
    let browserCount = 0;
    let mutatingCount = 0;
    for (let i = 0; i < list.length; i++) {
      const s = list[i];
      const at = 'step ' + (i + 1);
      if (!s || typeof s !== 'object') { defects.push(at + ': not an object'); continue; }
      const type = String(s.type || '').toLowerCase();
      if (type === 'http') {
        httpCount++;
        let u = null;
        try { u = new URL(String(s.url || '')); } catch { defects.push(at + ': http step has invalid url'); continue; }
        if (u.protocol !== 'http:' && u.protocol !== 'https:') defects.push(at + ': non-http(s) protocol');
        const baseHost = o.G && typeof o.G.normalizeHost === 'function' ? o.G.normalizeHost(u.hostname) : u.hostname;
        if (o.G && o.G.isProtectedHost && o.G.isProtectedHost(baseHost)) defects.push(at + ': targets a protected/local host (' + baseHost + ')');
        else if (scope.length && (!o.G || !o.G.isHostInScope(baseHost, scope))) defects.push(at + ': host not in scope (' + baseHost + ')');
        const m = String(s.method || 'GET').toUpperCase();
        if (MUTATING_METHODS.has(m)) {
          mutatingCount++;
          if (!allowWrites) defects.push(at + ': mutating ' + m + ' step needs Allow mutating HTTP');
          if (owned.length) {
            const blob = JSON.stringify(s);
            if (!owned.some((v) => v && blob.includes(v))) defects.push(at + ': state-changing step does not name an owned identifier');
          }
        }
      } else if (type === 'browser') {
        browserCount++;
        if (!s.op && !s.action) { defects.push(at + ': browser step missing op'); continue; }
        const op = String(s.op || s.action || '').toLowerCase();
        if (['click', 'type', 'press_key', 'select', 'click_at', 'run_js'].includes(op)) {
          mutatingCount++;
          if (!allowWrites) defects.push(at + ': browser write step (' + op + ') needs Allow mutating HTTP');
        }
        if (s.url && /^https?:\/\//i.test(String(s.url))) {
          let h = '';
          try { h = new URL(String(s.url)).hostname.toLowerCase(); } catch { /* ignore */ }
          const baseHost = o.G && typeof o.G.normalizeHost === 'function' ? o.G.normalizeHost(h) : h;
          if (o.G && o.G.isHostInScope && !o.G.isHostInScope(baseHost, scope)) defects.push(at + ': browser url host not in scope (' + baseHost + ')');
        }
      } else {
        defects.push(at + ': unknown step type "' + type + '" (expected http or browser)');
      }
      const blob = JSON.stringify(s);
      if (/\b(localhost|127\.0\.0\.1)\b/.test(blob) && !/in-scope|placeholder/i.test(blob)) defects.push(at + ': depends on localhost');
      if (/"\s*(Date\.now|Math\.random)\s*\(/.test(blob)) defects.push(at + ': uses per-run literal');
    }
    if (httpCount + browserCount > 0 && mutatingCount > 0 && !o.idempotenceDisabled) {
      // informational only: replay will require the writes gate
    }
    return { defects: [...new Set(defects)], httpCount, browserCount, mutatingCount };
  }

  function sanitizeHeaders(h) {
    const out = {};
    for (const [k, v] of Object.entries(h && typeof h === 'object' ? h : {})) {
      if (/^(set-cookie|cookie|authorization|x-api-key|x-auth-token|x-csrf-token)$/i.test(k)) out[k] = '***REDACTED***';
      else out[k] = String(v).slice(0, 400);
    }
    return out;
  }

  function buildTemplateRequests(args) {
    const placeholder = String(args.placeholder || '{{payload}}');
    const payloads = Array.isArray(args.payloads) ? args.payloads : [];
    const tpl = args.template;
    const out = [];
    if (tpl && payloads.length) {
      for (const raw of payloads) {
        const p = String(raw == null ? '' : raw);
        if (typeof tpl === 'string') {
          out.push({ url: tpl.split(placeholder).join(p), method: args.method || 'GET' });
        } else if (typeof tpl === 'object') {
          const clone = JSON.parse(JSON.stringify(tpl));
          for (const k of ['url', 'body']) {
            if (typeof clone[k] === 'string') clone[k] = clone[k].split(placeholder).join(p);
          }
          if (clone.headers && typeof clone.headers === 'object') {
            for (const hk of Object.keys(clone.headers)) {
              if (typeof clone.headers[hk] === 'string') clone.headers[hk] = clone.headers[hk].split(placeholder).join(p);
            }
          }
          out.push(clone);
        }
      }
    }
    if (Array.isArray(args.requests)) out.push(...args.requests);
    return out;
  }

  // ---------- Executor factory ----------
  function createExecutor(ctx) {
    const chrome = ctx.chrome;
    const G = ctx.G;

    function fail(error) { return { ok: false, error: String(error || 'failed').slice(0, 600) }; }
    function need(args, key) {
      if (args[key] === undefined || args[key] === null || args[key] === '') throw new Error('missing required argument: ' + key);
      return args[key];
    }
    function redactDeep(v, depth) {
      const d = depth || 0;
      if (v == null) return v;
      if (typeof v === 'string') return G.redactSecrets(v, 24000);
      if (typeof v !== 'object') return v;
      if (d > 8) return '[max-depth]';
      if (Array.isArray(v)) return v.slice(0, 300).map((x) => redactDeep(x, d + 1));
      const out = {};
      for (const [k, val] of Object.entries(v)) {
        if (k === 'image') { out[k] = val; continue; }
        out[k] = redactDeep(val, d + 1);
      }
      return out;
    }

    // ---- Durable per-host state ----
    async function loadState() {
      const data = await chrome.storage.local.get(STATE_KEY);
      const s = data && data[STATE_KEY];
      if (s && typeof s === 'object' && s.hosts) return s;
      return { v: 1, hosts: {} };
    }
    async function saveState(state) {
      // keep the store bounded
      try {
        for (const h of Object.keys(state.hosts)) {
          const hs = state.hosts[h];
          if (Array.isArray(hs.findings) && hs.findings.length > 300) hs.findings = hs.findings.slice(-300);
          if (Array.isArray(hs.notifications) && hs.notifications.length > 60) hs.notifications = hs.notifications.slice(-60);
          if (hs.chunks && Object.keys(hs.chunks).length > 160) {
            const keys = Object.keys(hs.chunks).slice(-160);
            const nc = {};
            for (const k of keys) nc[k] = hs.chunks[k];
            hs.chunks = nc;
          }
        }
      } catch { /* ignore */ }
      await chrome.storage.local.set({ [STATE_KEY]: state });
    }
    async function hostState(host, create) {
      const st = await loadState();
      const h = String(host || '').toLowerCase();
      if (!st.hosts[h] && create) {
        st.hosts[h] = {
          findings: [], accounts: [], identities: {}, owned: [], policy: null,
          map: {}, skills: {}, handled: {}, watch: null, hunt: null, blocked: [],
          assets: [], chunks: {}, calibration: [],
        };
      }
      return { st, hs: st.hosts[h] || null, host: h };
    }

    async function activeInfo() {
      const cfg = await ctx.getCfg();
      const tab = await ctx.getActiveTab();
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) return { cfg, tab: null, host: '', inScope: false };
      let host = '';
      try { host = new URL(tab.url).hostname.toLowerCase(); } catch { /* ignore */ }
      return { cfg, tab, host, inScope: !!host && G.isHostInScope(host, cfg.scopeHosts) };
    }
    async function requireActiveInScope() {
      const info = await activeInfo();
      if (!info.tab) throw new Error('No active http(s) tab');
      if (info.cfg.paused) throw new Error('Paused (STOP is active); resume in oub Cookie first');
      if (!info.inScope) throw new Error(info.host ? G.scopeGuardError(info.host, info.cfg.scopeHosts) : 'Active tab is out-of-scope');
      return info;
    }
    async function requireAgentHost() {
      const info = await activeInfo();
      if (!info.host) throw new Error('No active http(s) tab');
      if (!info.inScope) throw new Error(G.scopeGuardError(info.host, info.cfg.scopeHosts));
      return info;
    }
    async function agentOp(info, msg) {
      try {
        const r = await chrome.tabs.sendMessage(info.tab.id, { type: 'oub-agent', ...msg });
        if (!r) return fail('No response from page (reload the tab so content script is injected)');
        return r;
      } catch (e) {
        return fail(String((e && e.message) || e));
      }
    }

    // ---- Cookie jar + identities ----
    async function jarCookieHeader(url, cfg) {
      try {
        const u = new URL(url);
        if (!G.isHostInScope(u.hostname, cfg.scopeHosts)) return '';
        const list = await chrome.cookies.getAll({ url: u.href });
        return list.map((c) => c.name + '=' + c.value).join('; ');
      } catch { return ''; }
    }
    async function identityFor(host, name) {
      const { hs } = await hostState(host, false);
      if (!hs || !hs.identities) return null;
      return hs.identities[String(name || '')] || null;
    }
    function applyIdentityHeaders(baseHeaders, ident) {
      const out = {};
      for (const [k, v] of Object.entries(baseHeaders || {})) out[k] = String(v);
      if (ident) {
        for (const [k, v] of Object.entries(ident.headers || {})) out[k] = String(v);
        let cookie = ident.cookie || '';
        if (!cookie && Array.isArray(ident.cookies) && ident.cookies.length) {
          cookie = ident.cookies.map((c) => c.name + '=' + c.value).join('; ');
        }
        if (cookie && !Object.keys(out).some((k) => k.toLowerCase() === 'cookie')) out['Cookie'] = cookie;
      }
      return out;
    }
    function hasHeader(headers, name) {
      return Object.keys(headers || {}).some((k) => k.toLowerCase() === name.toLowerCase());
    }

    function validateHttpTarget(rawUrl, cfg) {
      let u;
      try { u = new URL(String(rawUrl || '')); } catch { throw new Error('Invalid URL'); }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('Only http(s) URLs are allowed');
      const host = u.hostname.toLowerCase();
      if (!G.isHostInScope(host, cfg.scopeHosts)) throw new Error(G.scopeGuardError(host, cfg.scopeHosts));
      return { url: u.href, host };
    }

    async function prepareRequest(cfg, req, asName) {
      const target = validateHttpTarget(req.url, cfg);
      const method = String(req.method || 'GET').toUpperCase();
      if (!/^[A-Z]{3,10}$/.test(method)) throw new Error('Invalid HTTP method');
      if (MUTATING_METHODS.has(method) && !cfg.agent.allowMutatingHttp) {
        throw new Error('Mutating HTTP method ' + method + ' blocked: enable "Allow mutating HTTP" in AI settings');
      }
      let headers = {};
      for (const [k, v] of Object.entries(req.headers && typeof req.headers === 'object' ? req.headers : {})) {
        headers[String(k)] = String(v);
      }
      let identity = null;
      if (asName && asName !== 'unauth') {
        identity = await identityFor(target.host, asName);
        if (!identity) throw new Error('Unknown identity "' + asName + '" for ' + target.host + ' -- save it with identity_save first');
        headers = applyIdentityHeaders(headers, identity);
      } else if (!asName) {
        if (!hasHeader(headers, 'cookie')) {
          const jar = await jarCookieHeader(target.url, cfg);
          if (jar) headers['Cookie'] = jar;
        }
      }
      return {
        url: target.url, method, headers,
        body: req.body == null ? '' : String(req.body),
        followRedirects: req.followRedirects !== false,
        maxBytes: Number(req.maxBytes) || 8192,
        offset: Number(req.offset) || 0,
        timeoutMs: Math.min(Math.max(Number(req.timeoutMs) || 20000, 1000), 60000),
      };
    }

    async function httpRequest(cfg, args) {
      const req = await prepareRequest(cfg, args, args.as);
      if (args.grep) req.grep = String(args.grep);
      const scopeHosts = cfg.scopeHosts;
      const r = await ctx.bridgePost('/net/http', { ...req, scopeHosts, allowMutating: !!cfg.agent.allowMutatingHttp });
      if (!r || r.ok === false) return fail((r && r.error) || 'bridge HTTP error');
      return {
        ok: true,
        status: r.status,
        headers: sanitizeHeaders(r.headers || {}),
        len: r.len,
        truncated: !!r.truncated,
        bodyId: r.bodyId,
        timingMs: r.timingMs,
        redirects: r.redirects || [],
        snippet: r.snippet || '',
      };
    }

    async function bridgeBatch(cfg, reqs, opts) {
      const o = opts || {};
      const prepared = [];
      for (const r of reqs) prepared.push(await prepareRequest(cfg, r, o.as));
      const r = await ctx.bridgePost('/net/batch', {
        requests: prepared,
        concurrency: Math.min(Math.max(Number(o.concurrency) || 4, 1), 10),
        delayMs: Math.min(Math.max(Number(o.delayMs) || 0, 0), 5000),
        snippetBytes: Math.min(Math.max(Number(o.snippetBytes) || 240, 64), 4096),
        scopeHosts: cfg.scopeHosts,
        allowMutating: !!cfg.agent.allowMutatingHttp,
      });
      if (!r || r.ok === false) throw new Error((r && r.error) || 'bridge batch error');
      return r.results || [];
    }

    // ---- Findings ----
    function findingSummary(f) {
      return {
        id: f.id, title: f.title, severity: f.severity, endpoint: f.endpoint,
        confidence: f.confidence || 'confirmed', status: f.status || 'recorded',
        triage: f.triage ? f.triage.verdict : null,
        replayed: !!(f.replay && f.replay.ok), drafted: !!(f.report && f.report.report),
        evidenced: !!(f.evidence && f.evidence.attachedAt), createdAt: f.createdAt,
      };
    }

    // ---- Browser helpers ----
    async function snapshotUi(info, limit) {
      return agentOp(info, { op: 'snapshot', limit: limit || 120 });
    }

    async function replayBrowserStep(info, step) {
      const op = String(step.op || step.action || '').toLowerCase();
      if (op === 'navigate') return executorWithCtx.driveNavigate(info, step.url);
      if (op === 'click') return agentOp(info, { op: 'click', id: step.id, text: step.text, selector: step.selector });
      if (op === 'type') return agentOp(info, { op: 'type', id: step.id, selector: step.selector, text: step.text || step.value || '', replace: step.replace !== false });
      if (op === 'get_url') return { ok: true, url: info.tab.url, title: info.tab.title };
      if (op === 'wait_for') return agentOp(info, { op: 'wait_for', selector: step.selector, text: step.text, timeoutMs: step.timeoutMs || 8000 });
      if (op === 'run_js') {
        if (!info.cfg.ai.allowAiJs) return fail('run_js disabled in AI settings');
        const r = await ctx.cdpEvaluate(info.tab.id, String(step.code || ''));
        return r || fail('no result');
      }
      return fail('unsupported browser step op: ' + op);
    }

    const executorWithCtx = {
      async driveNavigate(info, url) {
        const nav = G.validateNavUrl(url);
        if (!nav.ok) return fail(nav.error);
        if (!G.isHostInScope(nav.host, info.cfg.scopeHosts)) return fail(G.scopeGuardError(nav.host, info.cfg.scopeHosts));
        const r = await ctx.driveAction({ op: 'navigate', url: nav.url }, 'ai');
        return r || { ok: true };
      },
    };

    // ---- ask_user ----
    const ASK_TIMEOUT_MS = 120000;

    async function execTool(name, args) {
      const a = (args && typeof args === 'object') ? args : {};
      const tool = String(name || '');
      switch (tool) {
        // ================= OBSERVE =================
        case 'get_url': {
          const info = await requireActiveInScope();
          return { ok: true, url: info.tab.url, title: info.tab.title || '' };
        }
        case 'get_page_summary': {
          const info = await requireActiveInScope();
          return agentOp(info, { op: 'summary' });
        }
        case 'get_page_context': {
          const info = await requireActiveInScope();
          return agentOp(info, { op: 'context' });
        }
        case 'get_interactive_snapshot': {
          const info = await requireActiveInScope();
          return agentOp(info, { op: 'snapshot', limit: Math.min(Math.max(Number(a.limit) || 120, 1), 200) });
        }
        case 'get_text': {
          const info = await requireActiveInScope();
          if (a.id === undefined && !a.selector) return fail('get_text needs id or selector');
          return agentOp(info, { op: 'text', id: a.id, selector: a.selector });
        }
        case 'get_screenshot': {
          const info = await requireActiveInScope();
          const dataUrl = await chrome.tabs.captureVisibleTab(info.tab.windowId, { format: 'png' });
          if (!dataUrl) return fail('captureVisibleTab returned no data');
          return { ok: true, image: dataUrl, url: info.tab.url, note: 'Visible viewport screenshot; x,y pixels map 1:1 to click_at.' };
        }
        case 'read_mail': {
          return fail('read_mail is disabled in oub Cookie: mail hosts are in PROTECTED_HOSTS (fail-closed). Use the user mail tab manually.');
        }

        // ================= ACT =================
        case 'click': {
          const info = await requireActiveInScope();
          if (a.id === undefined && !a.text && !a.selector) return fail('click needs id, text or selector');
          const r = await agentOp(info, { op: 'click', id: a.id, text: a.text, selector: a.selector, dangerous: !!a.dangerous });
          if (r && r.ok) {
            await ctx.logActivity('agent', 'click ' + (a.text || a.id || a.selector) + ' -> ' + (r.label || ''), true);
          } else {
            await ctx.logActivity('agent', 'click refused: ' + ((r && r.error) || 'failed'), false);
          }
          return r;
        }
        case 'click_at': {
          const info = await requireActiveInScope();
          const x = Number(need(a, 'x'));
          const y = Number(need(a, 'y'));
          if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0 || x > 20000 || y > 20000) return fail('invalid x,y');
          const r = await ctx.cdpTrustedClick(info.tab.id, Math.round(x), Math.round(y));
          const ui = await snapshotUi(info, 120);
          return { ok: !!(r && r.ok), op: 'click_at', x, y, ui };
        }
        case 'press_key': {
          const info = await requireActiveInScope();
          const key = String(need(a, 'key'));
          if (a.id !== undefined || a.selector) {
            await agentOp(info, { op: 'focus', id: a.id, selector: a.selector });
          }
          const mods = { ctrl: !!a.ctrl, meta: !!a.meta, shift: !!a.shift, alt: !!a.alt };
          const count = Math.min(Math.max(Number(a.count) || 1, 1), 10);
          for (let i = 0; i < count; i++) await ctx.cdpKey(info.tab.id, key, mods);
          const ui = await snapshotUi(info, 120);
          return { ok: true, op: 'press_key', key, count, ui };
        }
        case 'type': {
          const info = await requireActiveInScope();
          if (a.id === undefined && !a.selector) return fail('type needs id or selector');
          const text = String(need(a, 'text'));
          const r = await agentOp(info, { op: 'type', id: a.id, selector: a.selector, text, replace: a.replace !== false });
          if (r && r.ok && a.submit) await ctx.cdpKey(info.tab.id, 'Enter', {});
          const ui = await snapshotUi(info, 120);
          return { ok: !!(r && r.ok), op: 'type', error: r && r.error, ui };
        }
        case 'select': {
          const info = await requireActiveInScope();
          if (a.id === undefined && !a.selector) return fail('select needs id or selector');
          const r = await agentOp(info, { op: 'select', id: a.id, selector: a.selector, value: need(a, 'value') });
          const ui = r && r.ok ? await snapshotUi(info, 120) : null;
          return { ok: !!(r && r.ok), op: 'select', error: r && r.error, ui };
        }
        case 'scroll': {
          const info = await requireActiveInScope();
          const r = await agentOp(info, { op: 'scroll', direction: a.direction || 'down', amount: Number(a.amount) || 500, id: a.id, selector: a.selector });
          return r;
        }
        case 'hover': {
          const info = await requireActiveInScope();
          return agentOp(info, { op: 'hover', id: a.id, text: a.text, selector: a.selector });
        }
        case 'right_click': {
          const info = await requireActiveInScope();
          return agentOp(info, { op: 'right_click', id: a.id, text: a.text, selector: a.selector });
        }
        case 'drag': {
          const info = await requireActiveInScope();
          return agentOp(info, { op: 'drag', fromId: a.fromId, fromText: a.fromText, fromSelector: a.fromSelector, fromX: a.fromX, fromY: a.fromY, toId: a.toId, toText: a.toText, toSelector: a.toSelector, toX: a.toX, toY: a.toY });
        }
        case 'navigate': {
          const info = await requireActiveInScope();
          const url = String(need(a, 'url'));
          return executorWithCtx.driveNavigate(info, url);
        }
        case 'wait_for': {
          const info = await requireActiveInScope();
          if (!a.selector && !a.text) return fail('wait_for needs selector or text');
          return agentOp(info, { op: 'wait_for', selector: a.selector, text: a.text, timeoutMs: Math.min(Math.max(Number(a.timeoutMs) || 8000, 200), 30000) });
        }

        // ================= HTTP =================
        case 'http_request': {
          const info = await requireActiveInScope();
          const r = await httpRequest(info.cfg, a);
          await ctx.logActivity('http', 'http_request ' + String((r && r.status) || 'ERR') + ' ' + String(a.method || 'GET') + ' ' + String(a.url || '').slice(0, 140), !!(r && r.ok));
          return r;
        }
        case 'http_batch': {
          const info = await requireActiveInScope();
          const reqs = buildTemplateRequests(a);
          if (!reqs.length) return fail('http_batch needs requests[] or template + payloads[]');
          if (reqs.length > 200) return fail('http_batch capped at 200 requests per call (got ' + reqs.length + ')');
          const results = await bridgeBatch(info.cfg, reqs, {
            as: a.as, concurrency: a.concurrency, delayMs: a.delayMs, snippetBytes: a.snippetBytes,
          });
          const summary = summarizeSweep(results);
          await ctx.logActivity('http', 'http_batch ' + results.length + ' requests, ' + summary.distinct + ' distinct', true);
          return { ok: true, ...summary };
        }
        case 'authz_matrix': {
          const info = await requireActiveInScope();
          const identities = Array.isArray(a.identities) ? a.identities : [];
          if (!identities.length) return fail('authz_matrix needs identities[]');
          if (identities.length > 12) return fail('authz_matrix capped at 12 identities');
          const prepared = [];
          for (const idn of identities) {
            let label = '';
            let req = { url: a.url, method: a.method || 'GET', headers: a.headers || {}, body: a.body, followRedirects: a.followRedirects, timeoutMs: a.timeoutMs };
            if (typeof idn === 'string') {
              label = idn;
              if (idn === 'unauth') {
                req.as = 'unauth';
              } else {
                const ident = await identityFor(new URL(req.url).hostname.toLowerCase(), idn);
                if (!ident) return fail('Unknown identity "' + idn + '"');
                req = { ...req, headers: applyIdentityHeaders(req.headers, ident) };
                req.as = undefined;
              }
            } else if (idn && typeof idn === 'object') {
              label = String(idn.name || idn.as || 'inline-' + prepared.length);
              if (idn.headers || idn.cookie) req.headers = applyIdentityHeaders(req.headers, { headers: idn.headers || {}, cookie: idn.cookie || '' });
              else if (idn.as) req.as = idn.as;
            }
            const p = await prepareRequest(info.cfg, req, req.as);
            p.identity = label;
            prepared.push(p);
          }
          const r = await ctx.bridgePost('/net/batch', {
            requests: prepared, concurrency: Math.min(prepared.length, 6), delayMs: 0,
            snippetBytes: 600, scopeHosts: info.cfg.scopeHosts, allowMutating: !!info.cfg.agent.allowMutatingHttp,
          });
          if (!r || r.ok === false) return fail((r && r.error) || 'bridge matrix error');
          const rows = (r.results || []).map((x, i) => ({ ...x, identity: prepared[i].identity }));
          const diff = diffMatrix(rows);
          await ctx.logActivity('http', 'authz_matrix ' + prepared.length + ' identities, ' + diff.differing + ' differ', true);
          return { ok: true, url: a.url, method: String(a.method || 'GET').toUpperCase(), ...diff };
        }
        case 'http_body': {
          const info = await requireActiveInScope();
          const r = await ctx.bridgePost('/net/body', {
            bodyId: need(a, 'bodyId'), grep: a.grep, grepFlags: String(a.grepFlags || ''),
            offset: Number(a.offset) || 0, maxBytes: Math.min(Math.max(Number(a.maxBytes) || 12000, 256), 64000),
          });
          if (!r || r.ok === false) return fail((r && r.error) || 'body not found');
          return { ok: true, bodyId: a.bodyId, len: r.len, offset: r.offset, truncated: !!r.truncated, text: r.text || '' };
        }
        case 'js': {
          const info = await requireActiveInScope();
          const action = String(need(a, 'action'));
          const hostSt = await hostState(info.host, true);
          const hs = hostSt.hs;
          if (action === 'urls') {
            const snap = await agentOp(info, { op: 'script_urls' });
            return snap;
          }
          if (action === 'chunks') {
            const snap = await agentOp(info, { op: 'script_urls' });
            let urls = Array.isArray(snap && snap.scripts) ? snap.scripts.map((s) => s.src).filter(Boolean) : [];
            if (Array.isArray(a.entries) && a.entries.length) urls = a.entries.slice(0, 20).map(String);
            if (a.url) urls = urls.filter((u) => u.includes(String(a.url)));
            urls = [...new Set(urls)].slice(0, Math.min(Math.max(Number(a.maxChunks) || 8, 1), 20));
            const loaded = [];
            for (let i = 0; i < urls.length; i++) {
              const r = await httpRequest(info.cfg, { url: urls[i], method: 'GET', maxBytes: 200 });
              if (!r.ok) { loaded.push({ src: urls[i], error: r.error }); continue; }
              const full = await ctx.bridgePost('/net/body', { bodyId: r.bodyId, offset: 0, maxBytes: 200000 });
              const text = (full && full.text) || '';
              const nChunks = Math.ceil(text.length / 24000) || 1;
              const ids = [];
              for (let c = 0; c < nChunks; c++) {
                const cid = 'c' + i + '_' + c;
                hs.chunks[cid] = { src: urls[i], text: text.slice(c * 24000, (c + 1) * 24000), at: Date.now() };
                ids.push(cid);
              }
              loaded.push({ src: urls[i], len: text.length, chunks: ids });
            }
            await saveState(hostSt.st);
            return { ok: true, loaded };
          }
          if (action === 'chunk') {
            const cid = String(a.chunk || '');
            const c = hs.chunks && hs.chunks[cid];
            if (!c) return fail('unknown chunk id (run action "chunks" first)');
            const off = Math.max(Number(a.offset) || 0, 0);
            const max = Math.min(Math.max(Number(a.maxBytes) || 8000, 256), 24000);
            return { ok: true, chunk: cid, src: c.src, len: c.text.length, offset: off, truncated: off + max < c.text.length, text: c.text.slice(off, off + max) };
          }
          if (action === 'grep') {
            const pat = String(a.pattern || '');
            if (!pat) return fail('grep needs pattern');
            let re;
            try { re = new RegExp(pat, String(a.flags || 'i')); } catch (e) { return fail('bad regex: ' + ((e && e.message) || e)); }
            const hits = [];
            for (const [cid, c] of Object.entries(hs.chunks || {})) {
              if (a.chunk && cid !== String(a.chunk)) continue;
              const lines = String(c.text || '').split(/\r?\n/);
              for (const line of lines) {
                if (hits.length >= 40) break;
                if (re.test(line)) hits.push({ chunk: cid, src: c.src, line: line.trim().slice(0, 300) });
              }
              if (hits.length >= 40) break;
            }
            return { ok: true, pattern: pat, hits };
          }
          return fail('unknown js action: ' + action);
        }

        // ================= HUNT / PIPELINE =================
        case 'hunt_start': {
          const info = await requireAgentHost();
          const { st, hs } = await hostState(info.host, true);
          hs.hunt = {
            active: true, goal: String(a.goal || '').slice(0, 500), rounds: Number(a.rounds) || 0,
            hours: Number(a.hours) || 0, startedAt: Date.now(),
            findingIdsAtStart: (hs.findings || []).map((f) => f.id),
          };
          await saveState(st);
          const prior = (hs.findings || []).map(findingSummary);
          return { ok: true, host: info.host, hunt: hs.hunt, prior };
        }
        case 'hunt_done': {
          const info = await requireAgentHost();
          const { st, hs } = await hostState(info.host, true);
          const startedIds = new Set((hs.hunt && hs.hunt.findingIdsAtStart) || []);
          const fresh = (hs.findings || []).filter((f) => !startedIds.has(f.id));
          if (!fresh.length) return fail('hunt_done refused: no new report_finding recorded during this hunt');
          const summary = String(a.summary || '').slice(0, 2000);
          hs.hunt = { ...(hs.hunt || {}), active: false, endedAt: Date.now(), summary, goalMet: !!a.goalMet, closure: a.closure || [] };
          await saveState(st);
          return { ok: true, summary, newFindings: fresh.map(findingSummary) };
        }
        case 'hunt_blocked': {
          const info = await requireAgentHost();
          const { st, hs } = await hostState(info.host, true);
          const rec = {
            at: Date.now(), target: String(a.target || '').slice(0, 300), constraint: String(a.constraint || '').slice(0, 600),
            tried: Array.isArray(a.tried) ? a.tried.slice(0, 20) : [], untried: Array.isArray(a.untried) ? a.untried.slice(0, 20) : [],
            leadId: a.leadId || null,
          };
          hs.blocked = [...(hs.blocked || []), rec].slice(-60);
          await saveState(st);
          return { ok: true, recorded: rec };
        }
        case 'report_finding': {
          const info = await requireAgentHost();
          const title = String(need(a, 'title')).slice(0, 300);
          const severity = String(need(a, 'severity')).toLowerCase();
          if (!['critical', 'high', 'medium', 'low', 'info'].includes(severity)) return fail('severity must be critical/high/medium/low/info');
          const endpoint = String(need(a, 'endpoint')).slice(0, 500);
          const impact = String(need(a, 'impact')).slice(0, 2000);
          const { st, hs } = await hostState(info.host, true);
          const key = (endpoint + '|' + title).toLowerCase().replace(/\s+/g, ' ').trim();
          const existing = (hs.findings || []).find((f) => ((f.endpoint + '|' + f.title).toLowerCase().replace(/\s+/g, ' ').trim() === key));
          if (existing) return { ok: true, deduped: true, id: existing.id, note: 'Already recorded for this host -- reuse this finding id.' };
          const nextN = (hs.findings || []).reduce((m, f) => { const n = parseInt(String(f.id || '').replace(/\D/g, ''), 10) || 0; return Math.max(m, n); }, 0) + 1;
          const rec = {
            id: 'F' + nextN, host: info.host, title, severity, endpoint, impact,
            poc: String(a.poc || '').slice(0, 4000),
            repro: a.repro && typeof a.repro === 'object' ? a.repro : null,
            cvss: String(a.cvss || '').slice(0, 200),
            score: typeof a.score === 'number' ? a.score : null,
            remediation: String(a.remediation || '').slice(0, 2000),
            confidence: a.confidence === 'likely' ? 'likely' : 'confirmed',
            bodyId: a.bodyId ? String(a.bodyId).slice(0, 100) : null,
            status: 'recorded', createdAt: new Date().toISOString(),
          };
          hs.findings = [...(hs.findings || []), rec];
          await saveState(st);
          await ctx.logActivity('finding', `report_finding ${rec.id} [${severity}] ${title}`, true);
          return { ok: true, id: rec.id, finding: rec };
        }
        case 'list_findings': {
          const info = await requireAgentHost();
          const { hs } = await hostState(info.host, false);
          let list = (hs && hs.findings) || [];
          if (a.severity) list = list.filter((f) => f.severity === String(a.severity).toLowerCase());
          if (a.status) list = list.filter((f) => String(f.status || 'recorded') === String(a.status).toLowerCase());
          return { ok: true, host: info.host, count: list.length, findings: list.map(findingSummary) };
        }
        case 'triage_finding': {
          const info = await requireAgentHost();
          const id = String(need(a, 'id'));
          const verdict = String(need(a, 'verdict')).toLowerCase();
          const { st, hs } = await hostState(info.host, false);
          const f = ((hs && hs.findings) || []).find((x) => x.id === id);
          if (!f) return fail('finding not found: ' + id);
          f.triage = {
            verdict, reason: String(a.reason || '').slice(0, 1200),
            bodyId: a.bodyId || null, browserProof: a.browserProof ? String(a.browserProof).slice(0, 500) : null,
            at: new Date().toISOString(),
          };
          f.status = 'triaged';
          await saveState(st);
          return { ok: true, id, triage: f.triage };
        }
        case 'save_report_draft': {
          const info = await requireAgentHost();
          const id = String(need(a, 'id'));
          const { st, hs } = await hostState(info.host, false);
          const f = ((hs && hs.findings) || []).find((x) => x.id === id);
          if (!f) return fail('finding not found: ' + id);
          const verdict = f.triage && f.triage.verdict;
          if (!['valid', 'confirmed'].includes(String(verdict || '').toLowerCase())) {
            return fail('save_report_draft refused: triage_finding verdict must be "valid" or "confirmed" first (current: ' + (verdict || 'none') + ')');
          }
          f.report = {
            report: String(need(a, 'report')).slice(0, 30000),
            platform: String(a.platform || '').slice(0, 60),
            draftUrl: String(a.draftUrl || '').slice(0, 400),
            savedOnPlatform: !!a.savedOnPlatform,
            note: String(a.note || '').slice(0, 600),
            at: new Date().toISOString(),
          };
          f.status = f.report.savedOnPlatform ? 'drafted' : 'report-written';
          await saveState(st);
          return { ok: true, id, status: f.status };
        }
        case 'program_policy_get': {
          const info = await requireAgentHost();
          const { hs } = await hostState(info.host, false);
          return { ok: true, host: info.host, policy: (hs && hs.policy) || null };
        }
        case 'program_policy_save': {
          const info = await requireAgentHost();
          const { st, hs } = await hostState(info.host, true);
          hs.policy = {
            host: info.host, programUrl: String(a.programUrl || '').slice(0, 400), platform: String(a.platform || '').slice(0, 60),
            inScope: Array.isArray(a.inScope) ? a.inScope.slice(0, 100) : [],
            outOfScope: Array.isArray(a.outOfScope) ? a.outOfScope.slice(0, 100) : [],
            excludedClasses: Array.isArray(a.excludedClasses) ? a.excludedClasses.slice(0, 100) : [],
            knownIssues: Array.isArray(a.knownIssues) ? a.knownIssues.slice(0, 100) : [],
            domains: Array.isArray(a.domains) ? a.domains.slice(0, 100) : [],
            notes: String(a.notes || '').slice(0, 4000), savedAt: new Date().toISOString(),
          };
          await saveState(st);
          return { ok: true, host: info.host, policy: hs.policy };
        }
        case 'triage_calibration': {
          const info = await requireAgentHost();
          const { hs } = await hostState(info.host, false);
          const findings = (hs && hs.findings) || [];
          const byVerdict = {};
          const reasons = [];
          for (const f of findings) {
            if (!f.triage) continue;
            byVerdict[f.triage.verdict] = (byVerdict[f.triage.verdict] || 0) + 1;
            reasons.push({ id: f.id, title: f.title, severity: f.severity, verdict: f.triage.verdict, reason: f.triage.reason });
          }
          return { ok: true, host: info.host, byVerdict, outcomes: reasons.slice(-30), note: 'Derived from local triage_finding verdicts for this host.' };
        }
        case 'replay_finding': {
          const info = await requireActiveInScope();
          const id = String(need(a, 'id'));
          const { st, hs } = await hostState(info.host, true);
          const f = (hs.findings || []).find((x) => x.id === id);
          if (!f) return fail('finding not found: ' + id);
          const steps = (f.repro && Array.isArray(f.repro.steps)) ? f.repro.steps : [];
          const insp = inspectRepro(steps, {
            scopeHosts: info.cfg.scopeHosts, owned: hs.owned || [], allowMutatingHttp: !!info.cfg.agent.allowMutatingHttp, G,
          });
          const reportDiff = insp.defects.slice();
          const stepResults = [];
          let stepFail = 0;
          const snapshot = [];
          for (let i = 0; i < steps.length; i++) {
            const s = steps[i];
            const type = String(s && s.type || '').toLowerCase();
            let r;
            if (type === 'http') {
              r = await httpRequest(info.cfg, { ...s, as: s.as || a.as });
              snapshot.push({ i, ok: !!(r && r.ok), status: r && r.status, bodyHash: r && r.ok ? (r.snippet || '').length : -1 });
              stepResults.push({ i: i + 1, type, ok: !!(r && r.ok), status: r && r.status, error: r && r.error, bodyId: r && r.bodyId });
            } else if (type === 'browser') {
              r = await replayBrowserStep(info, s);
              stepResults.push({ i: i + 1, type, op: s.op || s.action, ok: !!(r && r.ok), error: r && r.error });
            } else {
              r = { ok: false, error: 'unknown step type' };
              stepResults.push({ i: i + 1, type, ok: false, error: 'unknown step type' });
            }
            if (!r || !r.ok) stepFail++;
          }
          let reproducible = null;
          if (a.idempotence !== false && stepFail === 0 && steps.every((s) => String(s.type || '').toLowerCase() !== 'browser')) {
            reproducible = true;
            for (let i = 0; i < steps.length; i++) {
              const s = steps[i];
              if (String(s.type || '').toLowerCase() !== 'http') continue;
              const r = await httpRequest(info.cfg, { ...s, as: s.as || a.as });
              const again = { i, ok: !!(r && r.ok), status: r && r.status, bodyHash: r && r.ok ? (r.snippet || '').length : -1 };
              if (again.ok !== snapshot[i].ok || again.status !== snapshot[i].status) reproducible = false;
            }
          }
          if (stepFail > 0) reportDiff.push(stepFail + ' repro step(s) failed during replay');
          if (!reportDiff.length && f.confidence === 'likely') reportDiff.push('finding confidence is "likely" -- upgrade after proving');
          const okAll = stepFail === 0 && reportDiff.length === 0;
          f.replay = {
            at: new Date().toISOString(), ok: okAll, stepFail, steps: stepResults,
            reproducible, reportDiff: reportDiff.slice(0, 20),
          };
          if (okAll && f.status === 'recorded') f.status = 'replayed';
          await saveState(st);
          await ctx.logActivity('replay', `replay_finding ${id}: ${okAll ? 'PASS' : 'FAIL'} (${stepResults.length} steps, ${stepFail} failed)`, okAll);
          return { ok: okAll, id, stepResults, reproducible, reportDiff: reportDiff.slice(0, 20), note: okAll ? 'Replay passed.' : 'See stepResults and reportDiff.' };
        }
        case 'attach_evidence': {
          const info = await requireAgentHost();
          const id = String(need(a, 'id'));
          const { st, hs } = await hostState(info.host, false);
          const f = ((hs && hs.findings) || []).find((x) => x.id === id);
          if (!f) return fail('finding not found: ' + id);
          if (!f.replay) return fail('attach_evidence refused: run replay_finding first');
          f.evidence = {
            attachedAt: new Date().toISOString(),
            selector: String(a.selector || '').slice(0, 200),
            replayAt: f.replay.at,
            steps: f.replay.steps,
            note: 'Standalone mode: evidence stored on the local finding record (no platform draft exists).',
          };
          f.status = 'evidenced';
          await saveState(st);
          return { ok: true, id, evidence: f.evidence, note: 'Evidence attached to the local finding record.' };
        }
        case 'findings_outstanding': {
          const info = await requireAgentHost();
          const { hs } = await hostState(info.host, false);
          const list = (hs && hs.findings) || [];
          const outstanding = [];
          for (const f of list) {
            const owed = [];
            if (!f.replay) owed.push('replay');
            else if (!f.replay.ok) owed.push('replay-fix');
            if (!f.triage) owed.push('triage');
            if (f.triage && ['valid', 'confirmed'].includes(String(f.triage.verdict || '').toLowerCase()) && !f.report) owed.push('report-draft');
            if (f.triage && !f.evidence) owed.push('evidence');
            if (owed.length) outstanding.push({ id: f.id, title: f.title, severity: f.severity, status: f.status || 'recorded', owed });
          }
          return { ok: true, host: info.host, total: list.length, outstanding };
        }

        // ================= STATE / ACCOUNTS / IDENTITIES =================
        case 'account_list': {
          const info = await requireAgentHost();
          const { hs } = await hostState(info.host, false);
          const list = ((hs && hs.accounts) || []).filter((x) => !x.inactive).map((x) => ({
            id: x.id, email: x.email || '', username: x.username || '', role: x.role || '', program: x.program || '',
            note: x.note || '', hasPassword: !!x.password, hasSecret: !!x.secret, createdAt: x.createdAt,
          }));
          return { ok: true, host: info.host, accounts: list, note: 'Passwords stay local and are never returned to the model.' };
        }
        case 'account_save': {
          const info = await requireAgentHost();
          const { st, hs } = await hostState(info.host, true);
          const email = String(a.email || '').trim().toLowerCase();
          const username = String(a.username || '').trim();
          if (!email && !username) return fail('account_save needs email or username');
          hs.accounts = hs.accounts || [];
          const dup = hs.accounts.find((x) => (email && x.email === email) || (username && x.username === username));
          if (dup) {
            if (a.password) dup.password = String(a.password);
            if (a.secret) dup.secret = String(a.secret);
            if (a.role) dup.role = String(a.role);
            if (a.note) dup.note = String(a.note).slice(0, 500);
            dup.inactive = false;
            await saveState(st);
            return { ok: true, id: dup.id, updated: true, email: dup.email || '', username: dup.username || '' };
          }
          const id = 'A' + ((hs.accounts.reduce((m, x) => Math.max(m, parseInt(String(x.id || '').replace(/\D/g, ''), 10) || 0), 0)) + 1);
          const rec = {
            id, email, username, password: String(a.password || ''), secret: String(a.secret || ''),
            role: String(a.role || '').slice(0, 60), program: String(a.program || '').slice(0, 60),
            note: String(a.note || '').slice(0, 500), createdAt: new Date().toISOString(), inactive: false,
          };
          hs.accounts.push(rec);
          await saveState(st);
          return { ok: true, id, email, username, role: rec.role };
        }
        case 'account_forget': {
          const info = await requireAgentHost();
          const { st, hs } = await hostState(info.host, false);
          const list = (hs && hs.accounts) || [];
          const hit = list.find((x) => (a.id && x.id === String(a.id)) || (a.email && x.email === String(a.email).toLowerCase()) || (a.username && x.username === String(a.username)));
          if (!hit) return fail('account not found');
          hit.inactive = true;
          await saveState(st);
          return { ok: true, id: hit.id, inactive: true };
        }
        case 'identity_save': {
          const info = await requireAgentHost();
          const name = String(need(a, 'name')).trim().slice(0, 60);
          if (!name) return fail('identity name required');
          const { st, hs } = await hostState(info.host, true);
          hs.identities = hs.identities || {};
          const rec = {
            name, headers: {}, cookie: '', cookies: [], createdAt: new Date().toISOString(),
            note: String(a.note || '').slice(0, 300),
          };
          if (a.headers && typeof a.headers === 'object') {
            for (const [k, v] of Object.entries(a.headers)) rec.headers[String(k).slice(0, 80)] = String(v).slice(0, 4000);
          }
          if (a.cookie) rec.cookie = String(a.cookie).slice(0, 8000);
          if (a.capture !== false) {
            const storeId = await ctx.storeIdForTab(info.tab);
            const list = await ctx.getScopedCookies(info.tab.url, info.host, storeId);
            rec.cookies = list.map((c) => ({ name: c.name, value: c.value, domain: c.domain, path: c.path }));
            let auth = '';
            try {
              const ar = await chrome.tabs.sendMessage(info.tab.id, { type: 'oub-collect-auth' });
              if (ar && ar.authorization) auth = String(ar.authorization);
              if (ar && ar.extraHeaders && typeof ar.extraHeaders === 'object') {
                for (const [k, v] of Object.entries(ar.extraHeaders)) {
                  if (k && v && !/^cookie$/i.test(k)) rec.headers[k] = String(v).slice(0, 4000);
                }
              }
            } catch { /* ignore */ }
            if (auth) rec.headers.Authorization = auth;
          }
          hs.identities[name] = rec;
          await saveState(st);
          return {
            ok: true, host: info.host, name,
            headerNames: Object.keys(rec.headers), cookieCount: rec.cookies.length + (rec.cookie ? 1 : 0),
          };
        }
        case 'identity_list': {
          const info = await requireAgentHost();
          const { hs } = await hostState(info.host, false);
          const map = (hs && hs.identities) || {};
          const identities = Object.values(map).map((x) => ({
            name: x.name, headerNames: Object.keys(x.headers || {}),
            cookieCount: (x.cookies || []).length + (x.cookie ? 1 : 0),
            note: x.note || '', ageMs: Date.now() - new Date(x.createdAt || Date.now()).getTime(),
          }));
          return { ok: true, host: info.host, identities };
        }
        case 'identity_forget': {
          const info = await requireAgentHost();
          const name = String(need(a, 'name'));
          const { st, hs } = await hostState(info.host, false);
          if (!hs || !hs.identities || !hs.identities[name]) return fail('identity not found: ' + name);
          delete hs.identities[name];
          await saveState(st);
          return { ok: true, host: info.host, removed: name };
        }
        case 'owned_identity_save': {
          const info = await requireAgentHost();
          const value = String(need(a, 'value')).trim().slice(0, 300);
          const { st, hs } = await hostState(info.host, true);
          hs.owned = Array.isArray(hs.owned) ? hs.owned : [];
          if (!hs.owned.some((x) => x.value === value)) {
            hs.owned.push({ value, kind: String(a.kind || '').slice(0, 40), note: String(a.note || '').slice(0, 200), at: new Date().toISOString() });
          }
          await saveState(st);
          return { ok: true, host: info.host, owned: hs.owned.map((x) => x.value) };
        }
        case 'owned_identity_list': {
          const info = await requireAgentHost();
          const { hs } = await hostState(info.host, false);
          return { ok: true, host: info.host, owned: ((hs && hs.owned) || []) };
        }
        case 'owned_identity_forget': {
          const info = await requireAgentHost();
          const value = String(need(a, 'value'));
          const { st, hs } = await hostState(info.host, false);
          if (!hs || !Array.isArray(hs.owned)) return fail('no owned identifiers');
          hs.owned = hs.owned.filter((x) => x.value !== value);
          await saveState(st);
          return { ok: true, host: info.host, owned: hs.owned.map((x) => x.value) };
        }

        // ================= COOKIES / STORAGE / JS / NET WORK =================
        case 'get_cookies': {
          const info = await requireActiveInScope();
          let targetUrl = info.tab.url;
          if (a.url) {
            const t = validateHttpTarget(a.url, info.cfg);
            targetUrl = t.url;
          }
          const host = new URL(targetUrl).hostname.toLowerCase();
          const cookies = await ctx.getScopedCookies(targetUrl, host, await ctx.storeIdForTab(info.tab));
          return {
            ok: true, host, url: targetUrl, count: cookies.length,
            note: 'Values are masked. http_request attaches real cookies from the local jar automatically.',
            cookies: cookies.map((c) => ({
              name: c.name, domain: c.domain, path: c.path, secure: !!c.secure, httpOnly: !!c.httpOnly,
              sameSite: c.sameSite || '', valueMasked: c.value ? ('***(' + String(c.value).length + ' chars)') : '',
            })),
          };
        }
        case 'get_storage': {
          const info = await requireActiveInScope();
          const r = await agentOp(info, { op: 'storage' });
          if (!r || !r.ok) return r || fail('storage read failed');
          const clean = (m) => {
            const out = {};
            for (const [k, v] of Object.entries(m || {})) {
              const s = String(v == null ? '' : v);
              const redacted = G.redactSecrets(s, 600);
              out[k] = { len: s.length, value: /token|secret|pass|auth|key|jwt|session/i.test(k) ? '***REDACTED***' : redacted };
            }
            return out;
          };
          return { ok: true, url: r.url, local: clean(r.local), session: clean(r.session) };
        }
        case 'run_js': {
          const info = await requireActiveInScope();
          if (!info.cfg.ai.allowAiJs) return fail('run_js disabled by default: enable "Allow AI run_js" in AI settings');
          const code = String(need(a, 'code')).slice(0, 8000);
          const r = await ctx.cdpEvaluate(info.tab.id, code);
          if (!r || !r.ok) return fail((r && r.error) || 'evaluation failed');
          await ctx.logActivity('agent', 'run_js (' + code.length + ' chars)', true);
          return { ok: true, value: r.value };
        }
        case 'network_start': {
          const info = await requireActiveInScope();
          const r = await ctx.netStart(info.tab.id);
          return r || { ok: true };
        }
        case 'network_stop': {
          const info = await activeInfo();
          if (!info.tab) return { ok: true, note: 'No http tab; nothing to stop' };
          const r = await ctx.netStop(info.tab.id);
          return r || { ok: true };
        }
        case 'get_requests': {
          const info = await activeInfo();
          if (!info.tab) return fail('No active http(s) tab');
          const r = await ctx.netGet(info.tab.id, {
            urlContains: a.urlContains || '', method: a.method || '', status: a.status, type: a.type || '',
            includeAssets: !!a.includeAssets, headers: !!a.headers, bodyChars: Number(a.bodyChars) || 0,
            limit: Math.min(Math.max(Number(a.limit) || 40, 1), 200), clear: !!a.clear,
          });
          if (r && r.entries) r.entries = r.entries.filter((e) => a.includeAssets || !ASSET_EXT.test(e.url || '') && !['Image', 'Stylesheet', 'Font', 'Media'].includes(e.type || ''));
          return r || { ok: true, entries: [] };
        }

        // ================= MISC =================
        case 'notify': {
          const info = await activeInfo();
          const host = info.inScope ? info.host : (info.host || '_global');
          const { st, hs } = await hostState(host, true);
          hs.notifications = [...(hs.notifications || []), { at: Date.now(), title: String(a.title || '').slice(0, 120), message: String(need(a, 'message')).slice(0, 600) }];
          await saveState(st);
          await ctx.logActivity('notify', String(a.title || 'notify') + ': ' + String(a.message || '').slice(0, 180), true);
          return { ok: true, delivered: 'panel-feed', note: 'Zero-telemetry mode: no external channel is contacted.' };
        }
        case 'save_skill': {
          const info = await requireAgentHost();
          const name = String(need(a, 'name')).trim().slice(0, 80);
          const { st, hs } = await hostState(info.host, true);
          hs.skills = hs.skills || {};
          hs.skills[name] = { description: String(a.description || '').slice(0, 500), body: String(need(a, 'body')).slice(0, 12000), at: new Date().toISOString() };
          await saveState(st);
          return { ok: true, host: info.host, name };
        }
        case 'start_watch': {
          const info = await requireAgentHost();
          const { st, hs } = await hostState(info.host, true);
          hs.watch = { active: true, description: String(need(a, 'description')).slice(0, 500), startedAt: Date.now() };
          await saveState(st);
          return { ok: true, host: info.host, watch: hs.watch, note: 'Watch flag saved. Standalone extension does not auto-restart turns.' };
        }
        case 'stop_watch': {
          const info = await requireAgentHost();
          const { st, hs } = await hostState(info.host, true);
          hs.watch = { active: false, stoppedAt: Date.now() };
          await saveState(st);
          return { ok: true, host: info.host, watch: hs.watch };
        }
        case 'mark_handled': {
          const info = await requireAgentHost();
          const key = String(need(a, 'key')).trim().slice(0, 300);
          const { st, hs } = await hostState(info.host, true);
          hs.handled = hs.handled || {};
          hs.handled[key] = Date.now();
          const keys = Object.keys(hs.handled);
          if (keys.length > 500) { for (const k of keys.slice(0, keys.length - 500)) delete hs.handled[k]; }
          await saveState(st);
          return { ok: true, host: info.host, key };
        }
        case 'ask_user': {
          const question = String(need(a, 'question')).slice(0, 1000);
          await ctx.logActivity('ask', 'ask_user: ' + question.slice(0, 200), true);
          const r = await ctx.askUser(question, String(a.kind || '').slice(0, 40));
          return r;
        }
        case 'map_read': {
          const info = await requireAgentHost();
          const { hs } = await hostState(info.host, false);
          const map = (hs && hs.map) || {};
          if (a.tier) return { ok: true, host: info.host, tier: String(a.tier), data: map[String(a.tier)] || {} };
          return { ok: true, host: info.host, map };
        }
        case 'map_write': {
          const info = await requireAgentHost();
          const tier = String(a.tier || 'notes').slice(0, 40);
          const patch = (a.patch && typeof a.patch === 'object') ? a.patch : {};
          const { st, hs } = await hostState(info.host, true);
          hs.map = hs.map || {};
          hs.map[tier] = { ...(hs.map[tier] || {}), ...patch };
          const keys = Object.keys(hs.map[tier]);
          if (keys.length > 200) for (const k of keys.slice(0, keys.length - 200)) delete hs.map[tier][k];
          await saveState(st);
          return { ok: true, host: info.host, tier, keys: Object.keys(hs.map[tier]).length };
        }
        case 'oob_start': {
          const info = await activeInfo();
          const r = await ctx.bridgePost('/oob/start', { scopeHosts: info.cfg.scopeHosts });
          return (r && r.ok !== false) ? r : fail((r && r.error) || 'oob start failed');
        }
        case 'oob_check': {
          const info = await activeInfo();
          const r = await ctx.bridgePost('/oob/check', { token: a.token || '', url: a.url || '', scopeHosts: info.cfg.scopeHosts });
          return (r && r.ok !== false) ? r : fail((r && r.error) || 'oob check failed');
        }
        case 'recon': {
          const info = await requireAgentHost();
          const domain = String(a.domain || info.host).toLowerCase();
          if (!G.isHostInScope(domain, info.cfg.scopeHosts)) return fail(G.scopeGuardError(domain, info.cfg.scopeHosts));
          const maxTime = Math.min(Math.max(Number(a.maxTime) || 20, 3), 60);
          const r = await ctx.bridgePost('/recon', {
            action: String(need(a, 'action')), domain, maxTime, pattern: a.pattern || '', flags: String(a.flags || '').slice(0, 40),
            scopeHosts: info.cfg.scopeHosts,
          });
          return (r && r.ok !== false) ? r : fail((r && r.error) || 'recon failed');
        }
        case 'assets_discover': {
          const info = await requireActiveInScope();
          const { st, hs } = await hostState(info.host, true);
          const scopes = Array.isArray(a.scopes) ? a.scopes : info.cfg.scopeHosts;
          const hosts = new Set();
          for (const s of scopes) {
            const raw = String(s || '').trim().toLowerCase();
            if (!raw) continue;
            if (/^https?:\/\//i.test(raw)) {
              try { hosts.add(new URL(raw).hostname.toLowerCase()); } catch { /* ignore */ }
              continue;
            }
            if (raw.startsWith('*.')) {
              hosts.add(raw.slice(2));
              hosts.add('www.' + raw.slice(2));
              hosts.add('api.' + raw.slice(2));
              hosts.add('app.' + raw.slice(2));
            } else {
              hosts.add(raw.replace(/\/.*$/, ''));
            }
          }
          const existing = new Set((hs.assets || []).map((x) => x.host));
          hs.assets = hs.assets || [];
          for (const h of hosts) {
            if (!G.isHostInScope(h, info.cfg.scopeHosts)) continue;
            if (existing.has(h)) continue;
            hs.assets.push({ host: h, status: 'queued', findings: 0, note: '', addedAt: new Date().toISOString() });
          }
          await saveState(st);
          return { ok: true, host: info.host, queued: hs.assets.filter((x) => x.status === 'queued').length, total: hs.assets.length };
        }
        case 'asset_next': {
          const info = await requireActiveInScope();
          const { st, hs } = await hostState(info.host, true);
          hs.assets = hs.assets || [];
          const next = hs.assets.find((x) => x.status === 'queued');
          if (!next) return { ok: true, host: info.host, done: true, remaining: 0 };
          next.status = 'hunting';
          await saveState(st);
          const sig = hs.policy && hs.policy.knownIssues ? hs.policy.knownIssues.slice(0, 8) : [];
          return {
            ok: true, host: next.host, url: 'https://' + next.host + '/', why: 'queued from scope',
            remaining: hs.assets.filter((x) => x.status === 'queued').length, knownIssues: sig,
            note: 'Navigate to this host (in scope) and hunt it.',
          };
        }
        case 'asset_done': {
          const info = await requireActiveInScope();
          const host = String(need(a, 'host')).toLowerCase();
          const status = String(a.status || 'hunted').toLowerCase() === 'skipped' ? 'skipped' : 'hunted';
          const { st, hs } = await hostState(info.host, true);
          hs.assets = hs.assets || [];
          const item = hs.assets.find((x) => x.host === host);
          if (!item) return fail('asset not in queue: ' + host);
          if (status === 'hunted' && !(Number(a.findings) > 0 || (Array.isArray(a.closure) && a.closure.length))) {
            return fail('asset_done hunted refused: pass findings count > 0 or a closure note');
          }
          item.status = status;
          item.findings = Number(a.findings) || 0;
          item.note = String(a.note || '').slice(0, 500);
          item.closure = Array.isArray(a.closure) ? a.closure.slice(0, 20) : [];
          item.doneAt = new Date().toISOString();
          await saveState(st);
          return { ok: true, host, status, remaining: hs.assets.filter((x) => x.status === 'queued').length };
        }
        case 'assets_list': {
          const info = await requireActiveInScope();
          const { hs } = await hostState(info.host, false);
          const list = (hs && hs.assets) || [];
          const counts = { queued: 0, hunting: 0, hunted: 0, skipped: 0 };
          for (const x of list) counts[x.status] = (counts[x.status] || 0) + 1;
          const out = { ok: true, host: info.host, counts, total: list.length, topQueued: list.filter((x) => x.status === 'queued').slice(0, 20).map((x) => x.host) };
          if (a.state) out.items = list;
          return out;
        }
        default:
          return fail('Unknown tool: ' + tool);
      }
    }

    async function exec(name, args) {
      let result;
      try {
        result = await execTool(name, args);
      } catch (e) {
        result = fail(String((e && e.message) || e));
      }
      if (result && typeof result === 'object' && result.image) {
        return { ...result, image: result.image };
      }
      return redactDeep(result);
    }

    return { exec };
  }

  return {
    STATE_KEY,
    normalizeBody,
    summarizeSweep,
    diffMatrix,
    inspectRepro,
    sanitizeHeaders,
    buildTemplateRequests,
    createExecutor,
  };
});
