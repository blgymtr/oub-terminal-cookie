// Passive MAIN-world observer for oub-terminal Browser Link.
// Observes DOM-XSS sinks, postMessage handlers, and fetch/XHR/JS hidden API endpoints
// without modifying target behavior or injecting payloads.
(() => {
  if (window.__oubLinkInstalled) return;
  window.__oubLinkInstalled = true;
  const TAG = '__OUB_LINK_EVENT__';
  const seenSinks = new Set();
  const seenEps = new Set();
  const seenCsrf = new Set();
  const seenObjIds = new Set();
  const seenTraffic = new Set();
  const seenCookieSinks = new Set();
  const seenCookieReflects = new Set();
  const seenCacheAuth = new Set();
  const TRIVIAL_COOKIE_VALS = new Set(['true', 'false', 'yes', 'no', 'null', 'none', 'dark', 'light', 'en', 'en-us', 'tr', 'tr-tr', 'utf-8']);
  const SENSITIVE_COOKIE_NAME_RE = /sess|auth|tok|jwt|sid|csrf|xsrf|access|refresh|descope|passwd|secret/i;

  function parseReadableCookies() {
    const out = [];
    try {
      const raw = String(document.cookie || '');
      if (!raw) return out;
      for (const part of raw.split(';')) {
        const idx = part.indexOf('=');
        if (idx <= 0) continue;
        const name = part.slice(0, idx).trim();
        let val = part.slice(idx + 1).trim();
        try { val = decodeURIComponent(val); } catch { /* keep raw */ }
        if (!name || val.length < 5 || val.length > 512) continue;
        if (TRIVIAL_COOKIE_VALS.has(val.toLowerCase())) continue;
        out.push({ name: name.slice(0, 48), val, isAuth: SENSITIVE_COOKIE_NAME_RE.test(name) });
        if (out.length >= 40) break;
      }
    } catch { /* ignore */ }
    return out;
  }

  function checkCookieTaint(sink, val) {
    const s = String(val || '');
    if (!s || s.length < 5) return;
    for (const c of parseReadableCookies()) {
      if (c.val.length < 5) continue;
      if (s.includes(c.val)) {
        const key = `${sink}:${c.name}:${location.pathname}`;
        if (seenCookieSinks.has(key) || seenCookieSinks.size > 80) continue;
        seenCookieSinks.add(key);
        // Never emit raw cookie value; emit cookie NAME and sink only.
        emit('cookie-sink', { sink, cookieName: c.name, isAuthCookie: c.isAuth, path: location.pathname });
      }
    }
  }

  function checkCookieReflection(rawUrl, bodyText, source) {
    const txt = String(bodyText || '');
    if (!txt || txt.length < 6) return;
    const sample = txt.slice(0, 120000);
    let host = location.hostname;
    let p = location.pathname;
    try {
      const u = new URL(String(rawUrl || location.href), location.href);
      host = u.hostname;
      p = u.pathname;
    } catch { /* fallback */ }
    for (const c of parseReadableCookies()) {
      if (c.val.length < 6) continue;
      if (sample.includes(c.val)) {
        const key = `${source}:${c.name}:${host}:${p}`;
        if (seenCookieReflects.has(key) || seenCookieReflects.size > 60) continue;
        seenCookieReflects.add(key);
        emit('cookie-reflect', { cookieName: c.name, isAuthCookie: c.isAuth, host, path: p, source });
      }
    }
  }

  function checkAuthCacheHeaders(method, rawUrl, status, getHdr, hadAuthHdr) {
    try {
      const hasAuth = Boolean(hadAuthHdr || (document.cookie && document.cookie.trim().length > 0));
      if (!hasAuth || status < 200 || status >= 400) return;
      const u = new URL(String(rawUrl || ''), location.href);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
      const cc = String(getHdr('cache-control') || '').toLowerCase();
      const xCache = String(getHdr('x-cache') || getHdr('cf-cache-status') || getHdr('x-vercel-cache') || getHdr('x-cache-status') || '').trim();
      const ageNum = Number(getHdr('age') || 0);
      const vary = String(getHdr('vary') || '').toLowerCase();
      const isPrivateOrNoStore = cc.includes('private') || cc.includes('no-store') || cc.includes('no-cache');
      const isHit = /\bhit\b/i.test(xCache);
      const isPublic = cc.includes('public') || /s-maxage\s*=\s*[1-9]/i.test(cc);
      const varySafe = vary.includes('cookie') || vary.includes('authorization');
      if (varySafe) return;
      if (!isHit && !(isPublic && !isPrivateOrNoStore) && !(ageNum > 0 && !isPrivateOrNoStore)) return;
      const dedup = `${u.hostname}|${u.pathname}|${xCache}|${cc.slice(0, 40)}`;
      if (seenCacheAuth.has(dedup) || seenCacheAuth.size > 60) return;
      seenCacheAuth.add(dedup);
      emit('cache-auth', {
        method: String(method || 'GET').toUpperCase(),
        host: u.hostname,
        path: u.pathname,
        status: Number(status) || 0,
        cacheControl: cc.slice(0, 80),
        cacheStatus: xCache.slice(0, 40),
        age: Number.isFinite(ageNum) && ageNum > 0 ? Math.floor(ageNum) : 0,
        vary: vary.slice(0, 60),
      });
    } catch { /* ignore */ }
  }
  function summarizeJsonBody(raw) {
    if (typeof raw !== 'string' || !raw.trim() || raw.length > 65536) return null;
    const t = raw.trim();
    if (!t.startsWith('{') && !t.startsWith('[')) return null;
    try {
      const parsed = JSON.parse(t);
      const obj = Array.isArray(parsed) ? parsed[0] : parsed;
      if (!obj || typeof obj !== 'object') return null;
      const bodyKeys = Object.keys(obj).slice(0, 20);
      const graphqlOp = typeof obj.operationName === 'string' ? obj.operationName.slice(0, 80) : '';
      let graphqlKind = '';
      if (typeof obj.query === 'string') {
        const m = /^\s*(mutation|query|subscription)\b/i.exec(obj.query);
        if (m) graphqlKind = m[1].toLowerCase();
      }
      const varKeys = (obj.variables && typeof obj.variables === 'object' && !Array.isArray(obj.variables))
        ? Object.keys(obj.variables).slice(0, 20) : [];
      return { bodyKeys, graphqlOp, graphqlKind, varKeys };
    } catch {
      return null;
    }
  }
  function captureLineage() {
    try {
      const raw = String((new Error()).stack || '');
      const lines = raw.split('\n').slice(1);
      const out = [];
      for (const ln of lines) {
        const t = ln.trim();
        if (!t || t.includes('page-hook.js') || t.includes('chrome-extension://') || t.includes('captureLineage')) continue;
        out.push(t.slice(0, 140));
        if (out.length >= 5) break;
      }
      return out;
    } catch { return []; }
  }

  function emitTraffic(method, rawUrl, reqBody, status, respKeys, respBody, lineage, durationMs) {
    try {
      const u = new URL(String(rawUrl || ''), location.href);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
      const meta = summarizeJsonBody(reqBody) || { bodyKeys: [], graphqlOp: '', graphqlKind: '', varKeys: [] };
      const qKeys = [...new Set([...u.searchParams.keys()])].slice(0, 15);
      const dedup = `${method.toUpperCase()}|${u.hostname}|${u.pathname}|${meta.graphqlOp}|${meta.bodyKeys.join(',')}|${status}`;
      const frames = Array.isArray(lineage) ? lineage.slice(0, 5) : [];
      const dur = Number.isFinite(durationMs) && durationMs >= 0 ? Math.round(durationMs) : 0;
      const payload = {
        method: String(method || 'GET').toUpperCase(),
        host: u.hostname,
        path: u.pathname,
        queryKeys: qKeys,
        status: Number(status) || 0,
        durationMs: dur,
        graphqlOp: meta.graphqlOp,
        graphqlKind: meta.graphqlKind,
        bodyKeys: meta.bodyKeys,
        varKeys: meta.varKeys,
        respKeys: Array.isArray(respKeys) ? respKeys.slice(0, 20) : [],
        lineage: frames,
        respBody: typeof respBody === 'string' ? respBody.replace(/\s+/g, ' ').slice(0, 1500) : '',
      };
      // Always stream to local tab ring buffer (for browser_network / browser_lineage).
      try { window.postMessage({ __OUB_NET_LIVE__: true, payload }, '*'); } catch { /* ignore */ }
      if (seenTraffic.has(dedup) || seenTraffic.size > 400) return;
      seenTraffic.add(dedup);
      emit('traffic', payload);
    } catch { /* ignore */ }
  }
  const UUID_SEG_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const INT_SEG_RE = /^\d{3,18}$/;
  function harvestObjectIds(method, u) {
    try {
      const segs = u.pathname.split('/').filter(Boolean);
      for (const seg of segs) {
        let idType = null;
        if (UUID_SEG_RE.test(seg)) idType = 'uuid';
        else if (INT_SEG_RE.test(seg)) idType = 'int';
        if (!idType) continue;
        const key = `${u.hostname}:${u.pathname}:${seg}`;
        if (seenObjIds.has(key) || seenObjIds.size > 200) continue;
        seenObjIds.add(key);
        emit('object-id', { method: String(method || 'GET').toUpperCase(), host: u.hostname, path: u.pathname, id: seg, idType });
      }
      for (const [k, v] of u.searchParams.entries()) {
        if (!/(?:^|_|-)(?:id|uuid|order|report|user|org|account|tenant|doc|file)(?:s|id)?$/i.test(k)) continue;
        const idType = UUID_SEG_RE.test(v) ? 'uuid' : INT_SEG_RE.test(v) ? 'int' : null;
        if (!idType) continue;
        const key = `${u.hostname}:${u.pathname}?${k}=${v}`;
        if (seenObjIds.has(key) || seenObjIds.size > 200) continue;
        seenObjIds.add(key);
        emit('object-id', { method: String(method || 'GET').toUpperCase(), host: u.hostname, path: `${u.pathname}?${k}=`, id: v, idType });
      }
    } catch { /* ignore */ }
  }
  const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
  function checkCsrfHint(method, rawUrl, hdrObj) {
    const m = String(method || 'GET').toUpperCase();
    if (!MUTATING.has(m)) return;
    try {
      const u = new URL(String(rawUrl || ''), location.href);
      if (u.hostname !== location.hostname) return;
      const keys = Object.keys(hdrObj || {}).map((k) => k.toLowerCase());
      const hasProtection = keys.some((k) => k === 'authorization' || k.includes('csrf') || k.includes('xsrf') || k === 'x-requested-with');
      if (hasProtection) return;
      const key = `${m} ${u.pathname}`;
      if (seenCsrf.has(key) || seenCsrf.size > 40) return;
      seenCsrf.add(key);
      emit('csrf-hint', { method: m, host: u.hostname, path: u.pathname });
    } catch { /* ignore */ }
  }

  function emit(kind, payload) {
    try {
      window.postMessage({ [TAG]: true, kind, payload, host: location.hostname, path: location.pathname }, '*');
    } catch { /* ignore */ }
  }

  function recordEndpoint(method, rawUrl, source) {
    try {
      const u = new URL(String(rawUrl || ''), location.href);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
      const key = `${method.toUpperCase()} ${u.hostname}${u.pathname}`;
      if (seenEps.has(key) || seenEps.size > 500) { harvestObjectIds(method, u); return; }
      seenEps.add(key);
      emit('endpoint', { method: method.toUpperCase(), host: u.hostname, path: u.pathname, source });
      harvestObjectIds(method, u);
    } catch { /* ignore */ }
  }

  function recordSink(sink, detail) {
    const sample = String(detail || '').replace(/\s+/g, ' ').slice(0, 120);
    const hasInput = location.search.length > 1 || location.hash.length > 1;
    const key = `${sink}:${location.pathname}:${sample.slice(0, 40)}`;
    if (seenSinks.has(key) || seenSinks.size > 200) return;
    seenSinks.add(key);
    emit('sink', { sink, path: location.pathname, hasUrlInput: hasInput, sample });
  }

  // 1. Passive fetch & XHR endpoint discovery + in-memory host-mapped auth header cache
  // Tracks Authorization per target API host (e.g. app.target.example -> api.target.example) so rotating
  // or cross-domain Bearer tokens stay fresh automatically without ever logging raw values.
  const lastAuth = { authorization: '', extraHeaders: {}, hostTokens: {} };
  let authNotifyWindowStart = 0;
  let authNotifyCount = 0;
  function notifyAuthRotated(apiHost, authVal) {
    const now = Date.now();
    if (now - authNotifyWindowStart > 10_000) { authNotifyWindowStart = now; authNotifyCount = 0; }
    if (authNotifyCount >= 12) return;
    authNotifyCount++;
    try {
      window.postMessage({
        __OUB_AUTH_ROTATED__: true,
        pageHost: location.hostname,
        apiHost: String(apiHost || location.hostname).toLowerCase(),
        authorization: authVal,
      }, '*');
    } catch { /* ignore */ }
  }
  function captureAuthHeader(name, val, rawUrl = '') {
    const k = String(name || '').trim();
    const kl = k.toLowerCase();
    const v = String(val || '').replace(/[\r\n]+/g, ' ').trim();
    if (!v || v.length > 8192) return;
    if (kl === 'authorization') {
      let apiHost = location.hostname;
      if (rawUrl) {
        try {
          const u = new URL(String(rawUrl), location.href);
          if (u.protocol === 'http:' || u.protocol === 'https:') apiHost = u.hostname.toLowerCase();
        } catch { /* keep location.hostname */ }
      }
      const prev = lastAuth.hostTokens[apiHost];
      lastAuth.authorization = v;
      if (Object.keys(lastAuth.hostTokens).length < 25 || Object.hasOwn(lastAuth.hostTokens, apiHost)) {
        lastAuth.hostTokens[apiHost] = v;
      }
      if (prev !== v) notifyAuthRotated(apiHost, v);
    } else if (kl === 'x-auth-token' || kl === 'x-access-token' || kl === 'x-api-key' || kl === 'x-csrf-token' || kl === 'x-xsrf-token') {
      lastAuth.extraHeaders[k] = v;
    }
  }
  function scanInitHeaders(h, rawUrl = '') {
    if (!h) return;
    if (typeof Headers !== 'undefined' && h instanceof Headers) {
      h.forEach((v, k) => captureAuthHeader(k, v, rawUrl));
    } else if (Array.isArray(h)) {
      for (const pair of h) if (Array.isArray(pair) && pair.length >= 2) captureAuthHeader(pair[0], pair[1], rawUrl);
    } else if (typeof h === 'object') {
      for (const [k, v] of Object.entries(h)) captureAuthHeader(k, v, rawUrl);
    }
  }
  const origFetch = window.fetch;
  if (typeof origFetch === 'function') {
    window.fetch = function (input, init) {
      try {
        const url = typeof input === 'string' ? input : (input && input.url);
        const method = (init && init.method) || (input && input.method) || 'GET';
        if (url) recordEndpoint(method, url, 'fetch');
        const flatHdrs = {};
        const collectHdrs = (h) => {
          if (!h) return;
          if (typeof Headers !== 'undefined' && h instanceof Headers) h.forEach((v, k) => { flatHdrs[k] = v; });
          else if (Array.isArray(h)) { for (const p of h) if (Array.isArray(p) && p.length >= 2) flatHdrs[p[0]] = p[1]; }
          else if (typeof h === 'object') Object.assign(flatHdrs, h);
        };
        if (init && init.headers) { scanInitHeaders(init.headers, url); collectHdrs(init.headers); }
        if (input && typeof input === 'object' && input.headers) { scanInitHeaders(input.headers, url); collectHdrs(input.headers); }
        if (url) checkCsrfHint(method, url, flatHdrs);
        const hadAuthHdr = Object.keys(flatHdrs).some((k) => k.toLowerCase() === 'authorization');
        const bodyStr = init && typeof init.body === 'string' ? init.body : '';
        const lineage = captureLineage();
        const t0 = performance.now();
        const p = origFetch.apply(this, arguments);
        if (url && p && typeof p.then === 'function') {
          p.then((resp) => {
            try {
              const dur = performance.now() - t0;
              const st = resp ? resp.status : 0;
              const ct = resp && resp.headers ? (resp.headers.get('content-type') || '') : '';
              if (resp && resp.headers) {
                checkAuthCacheHeaders(method, url, st, (h) => resp.headers.get(h), hadAuthHdr);
              }
              if (ct.includes('json') && typeof resp.clone === 'function') {
                resp.clone().text().then((txt) => {
                  let rKeys = [];
                  try {
                    const j = JSON.parse(txt.slice(0, 32768));
                    if (j && typeof j === 'object' && !Array.isArray(j)) rKeys = Object.keys(j).slice(0, 20);
                  } catch { /* ignore */ }
                  emitTraffic(method, url, bodyStr, st, rKeys, txt, lineage, dur);
                }).catch(() => emitTraffic(method, url, bodyStr, st, [], '', lineage, dur));
              } else if ((ct.includes('text/html') || ct.includes('text/plain')) && typeof resp.clone === 'function') {
                resp.clone().text().then((txt) => {
                  checkCookieReflection(url, txt, 'fetch');
                  emitTraffic(method, url, bodyStr, st, [], '', lineage, dur);
                }).catch(() => emitTraffic(method, url, bodyStr, st, [], '', lineage, dur));
              } else {
                emitTraffic(method, url, bodyStr, st, [], '', lineage, dur);
              }
            } catch { /* ignore */ }
          }).catch(() => {});
        }
        return p;
      } catch { /* ignore */ }
      return origFetch.apply(this, arguments);
    };
  }
  const origOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (method, url) {
    try {
      this.__oubMeta = { method: method || 'GET', url: String(url || ''), headers: {}, lineage: captureLineage(), t0: 0 };
      if (url) recordEndpoint(method || 'GET', url, 'xhr');
    } catch { /* ignore */ }
    return origOpen.apply(this, arguments);
  };
  const origSend = XMLHttpRequest.prototype.send;
  if (typeof origSend === 'function') {
    XMLHttpRequest.prototype.send = function (body) {
      try {
        const m = this.__oubMeta;
        const bodyStr = typeof body === 'string' ? body : '';
        if (m && m.url) {
          m.t0 = performance.now();
          checkCsrfHint(m.method, m.url, m.headers || {});
          const hadAuth = Object.keys(m.headers || {}).some((k) => k.toLowerCase() === 'authorization');
          this.addEventListener('loadend', () => {
            try {
              const dur = m.t0 ? (performance.now() - m.t0) : 0;
              const hdrMap = Object.create(null);
              const rawHdrs = typeof this.getAllResponseHeaders === 'function' ? (this.getAllResponseHeaders() || '') : '';
              for (const line of rawHdrs.split(/\r?\n/)) {
                const idx = line.indexOf(':');
                if (idx > 0) hdrMap[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
              }
              checkAuthCacheHeaders(m.method, m.url, this.status, (h) => hdrMap[String(h || '').toLowerCase()] || '', hadAuth);
              let rKeys = [];
              const ct = hdrMap['content-type'] || '';
              const canReadText = !this.responseType || this.responseType === 'text';
              if (canReadText && ct.includes('json') && typeof this.responseText === 'string') {
                try {
                  const j = JSON.parse(this.responseText.slice(0, 32768));
                  if (j && typeof j === 'object' && !Array.isArray(j)) rKeys = Object.keys(j).slice(0, 20);
                } catch { /* ignore */ }
              } else if (canReadText && (ct.includes('text/html') || ct.includes('text/plain')) && typeof this.responseText === 'string') {
                checkCookieReflection(m.url, this.responseText, 'xhr');
              }
              emitTraffic(m.method, m.url, bodyStr, this.status, rKeys, canReadText ? this.responseText : '', m.lineage || [], dur);
            } catch { /* ignore */ }
          }, { once: true });
        }
      } catch { /* ignore */ }
      return origSend.apply(this, arguments);
    };
  }
  const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
  if (typeof origSetHeader === 'function') {
    XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
      try {
        captureAuthHeader(name, value, this.__oubMeta ? this.__oubMeta.url : '');
        if (this.__oubMeta && this.__oubMeta.headers) this.__oubMeta.headers[String(name || '')] = String(value || '');
      } catch { /* ignore */ }
      return origSetHeader.apply(this, arguments);
    };
  }

  // On-demand auth readout when the operator clicks "Sync Session -> tokens.json"
  const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/;
  function findStorageJwt() {
    for (const store of [window.localStorage, window.sessionStorage]) {
      try {
        if (!store) continue;
        for (let i = 0; i < Math.min(store.length, 80); i++) {
          const k = store.key(i);
          if (!k) continue;
          const v = store.getItem(k) || '';
          if (v.length > 16384) continue;
          const m = JWT_RE.exec(v);
          if (m) return `Bearer ${m[0]}`;
        }
      } catch { /* ignore */ }
    }
    return '';
  }
  const TECH_GLOBAL_NAMES = [
    '__NEXT_DATA__', '__NUXT__', '$nuxt', 'React', 'Vue', '__VUE__',
    'angular', 'getAllAngularRootElements', 'ng', 'jQuery', 'Shopify', '__sveltekit',
  ];
  window.addEventListener('message', (ev) => {
    if (ev.source !== window || !ev.data) return;
    if (ev.data.__OUB_GET_TECH_GLOBALS__ === true) {
      try {
        const present = [];
        for (let i = 0; i < TECH_GLOBAL_NAMES.length; i++) {
          const name = TECH_GLOBAL_NAMES[i];
          const desc = Object.getOwnPropertyDescriptor(window, name);
          if (desc) {
            // Never invoke getters; only check non-undefined data properties or presence of accessor.
            if ('value' in desc) {
              if (desc.value !== undefined && desc.value !== null) present.push(name);
            } else {
              present.push(name);
            }
          }
        }
        window.postMessage({ __OUB_TECH_GLOBALS_REPLY__: true, reqId: ev.data.reqId, globals: present }, '*');
      } catch { /* ignore */ }
      return;
    }
    if (ev.data.__OUB_GET_AUTH__ !== true) return;
    try {
      const auth = lastAuth.authorization || findStorageJwt();
      window.postMessage({
        __OUB_AUTH_REPLY__: true,
        reqId: ev.data.reqId,
        authorization: auth,
        extraHeaders: { ...lastAuth.extraHeaders },
        hostTokens: { ...lastAuth.hostTokens },
      }, '*');
    } catch { /* ignore */ }
  });

  // 2. Passive postMessage listener detection
  const origAdd = window.addEventListener;
  window.addEventListener = function (type, listener) {
    if (type === 'message' && typeof listener === 'function') {
      try {
        const src = Function.prototype.toString.call(listener);
        const checksOrigin = /\.origin\b/.test(src);
        if (!checksOrigin) recordSink('postMessage(no-origin-check)', src.slice(0, 100));
      } catch { /* ignore */ }
    }
    return origAdd.apply(this, arguments);
  };

  // 3. Passive DOM-XSS sink observation (innerHTML / insertAdjacentHTML / document.write)
  function checkTaint(val) {
    const s = String(val || '');
    if (!s) return false;
    const q = location.search ? decodeURIComponent(location.search.slice(1)) : '';
    const h = location.hash ? decodeURIComponent(location.hash.slice(1)) : '';
    if (q && q.length >= 4 && s.includes(q.slice(0, 24))) return true;
    if (h && h.length >= 4 && s.includes(h.slice(0, 24))) return true;
    return /<\s*(script|iframe|svg|img\b[^>]*onerror)/i.test(s);
  }
  const innerDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
  if (innerDesc && innerDesc.set) {
    Object.defineProperty(Element.prototype, 'innerHTML', {
      configurable: true,
      get: innerDesc.get,
      set(val) {
        try {
          if (checkTaint(val)) recordSink('Element.innerHTML', val);
          checkCookieTaint('Element.innerHTML', val);
        } catch { /* ignore */ }
        return innerDesc.set.call(this, val);
      },
    });
  }
  const origInsert = Element.prototype.insertAdjacentHTML;
  if (typeof origInsert === 'function') {
    Element.prototype.insertAdjacentHTML = function (pos, html) {
      try {
        if (checkTaint(html)) recordSink('Element.insertAdjacentHTML', html);
        checkCookieTaint('Element.insertAdjacentHTML', html);
      } catch { /* ignore */ }
      return origInsert.apply(this, arguments);
    };
  }
  const origWrite = Document.prototype.write;
  if (typeof origWrite === 'function') {
    Document.prototype.write = function (markup) {
      try {
        if (checkTaint(markup)) recordSink('document.write', markup);
        checkCookieTaint('document.write', markup);
      } catch { /* ignore */ }
      return origWrite.apply(this, arguments);
    };
  }

  // 4. Passive inline script hidden API path scan + reflected cookie check after DOM ready
  window.addEventListener('DOMContentLoaded', () => {
    try {
      const epRe = /["'`](\/(?:api|v[1-9]|graphql|internal|admin|oauth|auth|webhook)[a-zA-Z0-9_./{}:-]{2,90})["'`]/g;
      for (const sc of document.querySelectorAll('script:not([src])')) {
        const txt = sc.textContent || '';
        if (txt.length > 200000) continue;
        let m;
        while ((m = epRe.exec(txt)) !== null) recordEndpoint('GET', m[1], 'inline-js');
      }
      if (document.body && document.body.innerHTML) {
        checkCookieReflection(location.href, document.body.innerHTML, 'dom');
      }
    } catch { /* ignore */ }
  });

  // 5. Passive console / uncaught error ring stream (zero page alteration)
  let consoleBurstStart = 0;
  let consoleBurstCount = 0;
  function emitConsole(level, args, source = '') {
    try {
      const now = Date.now();
      if (now - consoleBurstStart > 5000) { consoleBurstStart = now; consoleBurstCount = 0; }
      if (consoleBurstCount >= 40) return;
      consoleBurstCount++;
      const parts = [];
      for (const a of args) {
        if (typeof a === 'string') parts.push(a);
        else if (a instanceof Error) parts.push(a.message || String(a));
        else { try { parts.push(JSON.stringify(a)); } catch { parts.push(String(a)); } }
      }
      const text = parts.join(' ').replace(/\s+/g, ' ').trim().slice(0, 320);
      if (!text) return;
      window.postMessage({ __OUB_CONSOLE__: true, level, text, source: String(source || location.pathname).slice(0, 120), host: location.hostname, ts: now }, '*');
    } catch { /* ignore */ }
  }
  for (const lvl of ['error', 'warn', 'log']) {
    const orig = console && console[lvl];
    if (typeof orig === 'function') {
      console[lvl] = function () {
        emitConsole(lvl, arguments);
        return orig.apply(this, arguments);
      };
    }
  }
  window.addEventListener('error', (ev) => {
    emitConsole('exception', [ev && ev.message ? ev.message : 'window error'], ev && ev.filename ? `${ev.filename}:${ev.lineno || 0}` : location.pathname);
  });
  window.addEventListener('unhandledrejection', (ev) => {
    const r = ev && ev.reason;
    emitConsole('exception', ['unhandledrejection:', r instanceof Error ? r.message : String(r || '')]);
  });
})();
