// Content script bridge: forwards passive events from page-hook.js to background.js,
// collects on-demand auth headers + localStorage/sessionStorage snapshots on Save,
// and applies/clears storage cleanly on Account A/B switch or Logout.
(() => {
  const TAG = '__OUB_LINK_EVENT__';
  window.addEventListener('message', (ev) => {
    if (ev.source !== window || !ev.data) return;
    if (ev.data[TAG] === true) {
      try {
        chrome.runtime.sendMessage({
          type: 'oub-event',
          kind: ev.data.kind,
          payload: ev.data.payload,
          host: ev.data.host || location.hostname,
        });
      } catch { /* extension reloaded */ }
      return;
    }
    if (ev.data.__OUB_AUTH_ROTATED__ === true && typeof ev.data.authorization === 'string') {
      try {
        chrome.runtime.sendMessage({
          type: 'oub-auth-rotated',
          pageHost: ev.data.pageHost || location.hostname,
          apiHost: ev.data.apiHost || location.hostname,
          authorization: ev.data.authorization,
        });
      } catch { /* extension reloaded */ }
      return;
    }
    if (ev.data.__OUB_NET_LIVE__ === true && ev.data.payload) {
      try {
        chrome.runtime.sendMessage({
          type: 'oub-net-live',
          host: location.hostname,
          payload: ev.data.payload,
        });
      } catch { /* extension reloaded */ }
      return;
    }
    if (ev.data.__OUB_CONSOLE__ === true) {
      try {
        chrome.runtime.sendMessage({
          type: 'oub-console-live',
          host: ev.data.host || location.hostname,
          level: ev.data.level || 'log',
          text: ev.data.text || '',
          source: ev.data.source || '',
          ts: ev.data.ts || Date.now(),
        });
      } catch { /* extension reloaded */ }
    }
  });

  function snapshotStorage() {
    const out = { local: {}, session: {} };
    let total = 0;
    const MAX_TOTAL = 60 * 1024;
    for (const [name, store] of [['local', window.localStorage], ['session', window.sessionStorage]]) {
      try {
        if (!store) continue;
        for (let i = 0; i < Math.min(store.length, 60); i++) {
          const k = store.key(i);
          if (!k) continue;
          const v = store.getItem(k) || '';
          if (v.length > 8192 || total + k.length + v.length > MAX_TOTAL) continue;
          out[name][k] = v;
          total += k.length + v.length;
        }
      } catch { /* storage blocked */ }
    }
    return out;
  }

  // ---- Active page control (OUB-COOKIE v1.3): stable-id snapshot, structured read, and one action. ----
  // Elements get a stable integer id (data-oub-id) so an agent never guesses a CSS selector.
  let __oubSeq = 0;
  function ensureId(el) {
    let id = el.getAttribute('data-oub-id');
    if (!id) { id = 'o' + (++__oubSeq); el.setAttribute('data-oub-id', id); }
    return id;
  }
  function isVisible(el) {
    if (!el || !el.getBoundingClientRect) return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    let s;
    try { s = getComputedStyle(el); } catch { return true; }
    return s.visibility !== 'hidden' && s.display !== 'none' && s.opacity !== '0';
  }
  const MAX_DEEP_DEPTH = 8;
  const MAX_BATCH_SETTLE_MS = 5000;
  function isSensitiveField(el) {
    if (!el) return false;
    const tag = String(el.tagName || '').toUpperCase();
    if (tag === 'INPUT') {
      const tp = String((el.getAttribute && el.getAttribute('type')) || el.type || '').toLowerCase();
      if (tp === 'password') return true;
    }
    if (tag === 'INPUT' || tag === 'TEXTAREA') {
      const ac = String((el.getAttribute && el.getAttribute('autocomplete')) || '').toLowerCase().trim();
      if (ac) {
        for (const tok of ac.split(/\s+/)) {
          if (tok === 'current-password' || tok === 'new-password' || tok === 'one-time-code' || tok.startsWith('cc-')) {
            return true;
          }
        }
      }
    }
    return false;
  }
  function sensitiveValueState(el) {
    const v = el && el.value;
    return (v !== undefined && v !== null && String(v).length > 0) ? 'filled' : 'empty';
  }
  function scrubSensitiveValues(text) {
    let s = String(text || '');
    if (!s) return s;
    try {
      for (const el of queryAllDeep('input,textarea')) {
        if (!isSensitiveField(el)) continue;
        const v = el.value === undefined || el.value === null ? '' : String(el.value);
        if (v.length >= 4 && s.includes(v)) {
          s = s.split(v).join('[REDACTED]');
        }
      }
    } catch { /* ignore */ }
    return s;
  }
  function queryAllDeep(sel, root = document, depth = 0, out = []) {
    if (!root || depth > MAX_DEEP_DEPTH || out.length >= 400) return out;
    try {
      for (const n of root.querySelectorAll(sel)) {
        out.push(n);
        if (out.length >= 400) return out;
      }
    } catch { /* ignore invalid selector */ }
    try {
      for (const el of root.querySelectorAll('*')) {
        if (out.length >= 400) return out;
        if (el.shadowRoot) queryAllDeep(sel, el.shadowRoot, depth + 1, out);
        if (el.tagName === 'IFRAME') {
          try { if (el.contentDocument) queryAllDeep(sel, el.contentDocument, depth + 1, out); } catch { /* cross-origin iframe */ }
        }
      }
    } catch { /* ignore */ }
    return out;
  }
  function buildSnapshot(opts) {
    const o = opts && typeof opts === 'object' ? opts : {};
    const limit = Math.max(1, Math.min(250, Number(o.limit) || 140));
    const viewportOnly = Boolean(o.viewportOnly);
    const filterQ = typeof o.filter === 'string' ? o.filter.trim().toLowerCase() : '';
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 800;
    const sel = 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[role="switch"],[role="combobox"],[onclick],[contenteditable="true"]';
    let els = [];
    try { els = queryAllDeep(sel).filter(isVisible); } catch { els = []; }
    const items = [];
    for (const el of els) {
      const r = el.getBoundingClientRect();
      const inVp = r.bottom >= 0 && r.right >= 0 && r.top <= vh && r.left <= vw;
      if (viewportOnly && !inVp) continue;
      const text = accessibleLabel(el).slice(0, 80);
      const name = (el.getAttribute('name') || el.id || '').slice(0, 60);
      const role = (el.getAttribute('role') || '').slice(0, 24);
      if (filterQ && !text.toLowerCase().includes(filterQ) && !name.toLowerCase().includes(filterQ) && !role.toLowerCase().includes(filterQ)) continue;
      const sensitive = isSensitiveField(el);
      const item = {
        id: ensureId(el),
        tag: el.tagName.toLowerCase(),
        type: (el.getAttribute('type') || '').slice(0, 20),
        role,
        name,
        text: sensitive ? '' : text,
        href: el.tagName === 'A' ? (el.getAttribute('href') || '').slice(0, 200) : '',
        disabled: !!el.disabled,
        rect: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)],
        inViewport: inVp,
      };
      if (sensitive) {
        item.sensitive = true;
        item.valueState = sensitiveValueState(el);
      }
      if (el.tagName === 'INPUT' && (item.type === 'checkbox' || item.type === 'radio')) item.checked = !!el.checked;
      items.push(item);
      if (items.length >= limit) break;
    }
    return {
      ok: true,
      url: location.href,
      title: document.title,
      viewport: { width: vw, height: vh, scrollY: Math.round(window.scrollY || 0) },
      count: items.length,
      items,
    };
  }
  function showSomOverlay(limit) {
    hideSomOverlay();
    const snap = buildSnapshot({ viewportOnly: true, limit: Math.min(120, Number(limit) || 90) });
    const layer = document.createElement('div');
    layer.id = '__oub_som_layer';
    layer.setAttribute('aria-hidden', 'true');
    layer.style.cssText = 'position:fixed;inset:0;z-index:2147483646;pointer-events:none;overflow:hidden;';
    for (const it of snap.items) {
      const [x, y, w, h] = it.rect || [0, 0, 0, 0];
      if (w < 4 || h < 4) continue;
      const box = document.createElement('div');
      box.style.cssText = `position:fixed;left:${x}px;top:${y}px;width:${w}px;height:${h}px;border:1.5px solid #ff3b5c;box-sizing:border-box;`;
      const tag = document.createElement('span');
      tag.textContent = it.id;
      tag.style.cssText = 'position:absolute;left:-1.5px;top:-15px;padding:0 3px;background:#facc15;color:#09090c;border:1.5px solid #09090c;box-shadow:1.5px 1.5px 0 #000;font:800 10px/13px ui-monospace,Consolas,monospace;white-space:nowrap;';
      box.appendChild(tag);
      layer.appendChild(box);
    }
    try { (document.documentElement || document.body).appendChild(layer); } catch { /* ignore */ }
    return snap;
  }
  function hideSomOverlay() {
    const prev = document.getElementById('__oub_som_layer');
    if (prev && prev.parentNode) prev.parentNode.removeChild(prev);
  }
  function findElementByLabel(label) {
    const q = String(label || '').trim().toLowerCase();
    if (!q) return null;
    const sel = 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="tab"],[role="menuitem"],[contenteditable="true"]';
    let els = [];
    try { els = queryAllDeep(sel).filter(isVisible); } catch { els = []; }
    let partial = null;
    for (const el of els) {
      const lbl = elementLabel(el).toLowerCase();
      const ph = String(el.getAttribute('placeholder') || '').toLowerCase();
      const nm = String(el.getAttribute('name') || el.id || '').toLowerCase();
      if (lbl === q || ph === q || nm === q) return el;
      if (!partial && (lbl.includes(q) || ph.includes(q) || nm.includes(q))) partial = el;
    }
    return partial;
  }
  function collectSources() {
    const seen = new Set();
    const out = [];
    try {
      for (const e of performance.getEntriesByType('resource') || []) {
        const name = String(e.name || '');
        if (!/^https?:\/\//i.test(name)) continue;
        const it = String(e.initiatorType || '');
        const isJsOrWasm = it === 'script' || /\.m?js(\?|$)/i.test(name) || /\.wasm(\?|$)/i.test(name);
        if (!isJsOrWasm) continue;
        if (seen.has(name)) continue;
        seen.add(name);
        out.push({
          url: name.slice(0, 400),
          kind: /\.wasm(\?|$)/i.test(name) ? 'wasm' : 'script',
          transferSize: Number(e.transferSize) || 0,
          encodedSize: Number(e.encodedBodySize) || 0,
          durationMs: Math.round(Number(e.duration) || 0),
        });
        if (out.length >= 160) break;
      }
    } catch { /* ignore */ }
    for (const sc of document.querySelectorAll('script[src]')) {
      const src = sc.src || '';
      if (!src || seen.has(src)) continue;
      seen.add(src);
      out.push({ url: src.slice(0, 400), kind: 'script', transferSize: 0, encodedSize: 0, durationMs: 0 });
      if (out.length >= 160) break;
    }
    const inlineCount = document.querySelectorAll('script:not([src])').length;
    return { ok: true, url: location.href, count: out.length, inlineScripts: inlineCount, sources: out };
  }
  const __activeWaits = new Map();
  let __batchAbortCode = '';
  async function waitForCondition(msg) {
    const timeoutMs = Math.max(100, Math.min(15000, Number(msg.timeoutMs) || 5000));
    const selector = typeof msg.selector === 'string' ? msg.selector.trim() : '';
    const goneSelector = typeof msg.goneSelector === 'string' ? msg.goneSelector.trim() : '';
    const text = typeof msg.text === 'string' ? msg.text.trim() : '';
    const urlContains = typeof msg.urlContains === 'string' ? msg.urlContains.trim() : '';
    const idleMs = Number(msg.idleMs) > 0 ? Math.min(5000, Number(msg.idleMs)) : 0;
    const waitKey = msg.actionId ? String(msg.actionId) : ('w-' + Math.random().toString(36).slice(2, 10));
    const t0 = Date.now();
    let cancelled = null;
    const cancelObj = { cancel: (code) => { cancelled = code || 'ACTION_CANCELLED'; } };
    __activeWaits.set(waitKey, cancelObj);
    try {
      if (idleMs > 0 && !selector && !goneSelector && !text && !urlContains) {
        return await new Promise((resolve) => {
          let lastMut = Date.now();
          let obs = null;
          try {
            obs = new MutationObserver(() => { lastMut = Date.now(); });
            obs.observe(document.documentElement || document.body, { childList: true, subtree: true, attributes: true });
          } catch { /* ignore */ }
          const done = (res) => { clearInterval(iv); if (obs) try { obs.disconnect(); } catch { /* ignore */ } resolve(res); };
          cancelObj.cancel = (code) => done({ ok: false, code: code || 'ACTION_CANCELLED', error: code === 'PAUSED' ? 'wait halted: STOP is active' : 'wait cancelled', waitedMs: Date.now() - t0, url: location.href });
          const iv = setInterval(() => {
            const now = Date.now();
            if (cancelled) done({ ok: false, code: cancelled, error: cancelled === 'PAUSED' ? 'wait halted: STOP is active' : 'wait cancelled', waitedMs: now - t0, url: location.href });
            else if (now - lastMut >= idleMs) done({ ok: true, matched: 'dom_idle', waitedMs: now - t0, url: location.href, title: document.title });
            else if (now - t0 >= timeoutMs) done({ ok: false, timeout: true, error: `dom did not settle within ${timeoutMs}ms`, waitedMs: now - t0, url: location.href });
          }, 80);
        });
      }
      const check = () => {
        if (selector) {
          try { const n = document.querySelector(selector); if (!n || !isVisible(n)) return false; } catch { return false; }
        }
        if (goneSelector) {
          try { const n = document.querySelector(goneSelector); if (n && isVisible(n)) return false; } catch { return false; }
        }
        if (text) {
          const body = (document.body && document.body.innerText) || '';
          if (!body.toLowerCase().includes(text.toLowerCase())) return false;
        }
        if (urlContains) {
          if (!location.href.toLowerCase().includes(urlContains.toLowerCase())) return false;
        }
        return true;
      };
      while (Date.now() - t0 < timeoutMs) {
        if (cancelled) return { ok: false, code: cancelled, error: cancelled === 'PAUSED' ? 'wait halted: STOP is active' : 'wait cancelled', waitedMs: Date.now() - t0, url: location.href };
        if (check()) return { ok: true, matched: selector || goneSelector || text || urlContains || 'ready', waitedMs: Date.now() - t0, url: location.href, title: document.title };
        await new Promise((r) => {
          const t = setTimeout(r, 90);
          cancelObj.cancel = (code) => { cancelled = code || 'ACTION_CANCELLED'; clearTimeout(t); r(); };
        });
      }
      if (cancelled) return { ok: false, code: cancelled, error: cancelled === 'PAUSED' ? 'wait halted: STOP is active' : 'wait cancelled', waitedMs: Date.now() - t0, url: location.href };
      return { ok: false, timeout: true, error: `wait condition not met within ${timeoutMs}ms`, waitedMs: Date.now() - t0, url: location.href };
    } finally {
      __activeWaits.delete(waitKey);
    }
  }
  function buildRead() {
    const rawText = (document.body && document.body.innerText || '').replace(/\s+/g, ' ').trim();
    const text = scrubSensitiveValues(rawText);
    let headings = [];
    try { headings = [...document.querySelectorAll('h1,h2,h3')].slice(0, 30).map((h) => scrubSensitiveValues((h.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 120))).filter(Boolean); } catch { /* ignore */ }
    return { ok: true, url: location.href, title: document.title, headings, text: text.slice(0, 4000) };
  }
  function elById(id) {
    if (!id) return null;
    try {
      const safe = String(id).replace(/["\\]/g, '');
      const hit = queryAllDeep(`[data-oub-id="${safe}"]`)[0];
      if (hit) return hit;
    } catch { /* ignore */ }
    return document.getElementById(String(id));
  }
  function setInputValue(node, val) {
    node.focus();
    const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')
      || Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value');
    if (proto && proto.set) proto.set.call(node, val); else node.value = val;
    node.dispatchEvent(new Event('input', { bubbles: true }));
    node.dispatchEvent(new Event('change', { bubbles: true }));
  }
  const G = typeof globalThis !== 'undefined' && globalThis.OubGuards ? globalThis.OubGuards : null;
  const DESTRUCTIVE_CLICK_RE = (G && G.DESTRUCTIVE_CLICK_RE) || /\b(delete\s+(?:my\s+)?account|remove\s+(?:my\s+)?account|close\s+(?:my\s+)?account|deactivate\s+(?:my\s+)?account|delete\s+(?:org|organization|workspace|team|project|all|repository|repo|database|cluster|bucket)|erase\s+(?:all|account|data|workspace|org|organization|project)|wipe\s+all|purge\s+all|reset\s+all|factory\s+reset|permanently\s+delete|confirm\s+delete|destroy\s+(?:all|workspace|account|cluster|database|project)|terminate\s+account|confirm\s+purchase|place\s+order|complete\s+order|buy\s+now|checkout|pay\s+now|send\s+payment|wire\s+transfer|transfer\s+(?:funds|money|ownership)|withdraw\s+all|revoke\s+all|cancel\s+subscription|drop\s+(?:table|database|schema|collection|all))\b/i;
  function textOf(el) {
    if (!el) return '';
    const inner = el.innerText;
    if (inner !== undefined && inner !== null) return String(inner);
    return el.textContent ? String(el.textContent) : '';
  }
  function composedParent(node) {
    if (!node) return null;
    if (node.assignedSlot) return node.assignedSlot;
    if (node.parentElement) return node.parentElement;
    const p = node.parentNode;
    if (p && (p.nodeType === 11 || (p.host && !p.tagName))) return p.host || null;
    if (p && p.tagName) return p;
    return null;
  }
  function slottedTextOf(el) {
    if (!el) return '';
    const out = [];
    const readSlot = (sl) => {
      if (!sl || typeof sl.assignedNodes !== 'function') return;
      try {
        for (const n of sl.assignedNodes({ flatten: true }) || []) {
          const t = n && (n.nodeType === 3 ? n.textContent : textOf(n));
          if (t) out.push(String(t));
        }
      } catch { /* ignore */ }
    };
    if (String(el.tagName || '').toUpperCase() === 'SLOT') readSlot(el);
    if (el.querySelectorAll) {
      try { for (const sl of el.querySelectorAll('slot')) readSlot(sl); } catch { /* ignore */ }
    }
    if (el.shadowRoot && el.shadowRoot.querySelectorAll) {
      try { for (const sl of el.shadowRoot.querySelectorAll('slot')) readSlot(sl); } catch { /* ignore */ }
    }
    return out.join(' ').replace(/\s+/g, ' ').trim();
  }
  function descendantShadowText(el, depth = 0, budget = { left: 200 }, visited = new Set()) {
    if (!el || depth > 4 || budget.left <= 0 || visited.has(el)) return '';
    visited.add(el);
    const out = [];
    const append = (s) => {
      const clean = String(s || '').replace(/\s+/g, ' ').trim();
      if (!clean || budget.left <= 0) return;
      const chunk = clean.slice(0, budget.left);
      out.push(chunk);
      budget.left -= chunk.length;
    };
    const kids = [];
    if (el.children && el.children.length) {
      for (let i = 0; i < el.children.length; i++) kids.push(el.children[i]);
    } else if (el.querySelectorAll) {
      try { for (const k of el.querySelectorAll('*')) kids.push(k); } catch { /* ignore */ }
    }
    for (const k of kids) {
      if (budget.left <= 0) break;
      if (k && k.shadowRoot) {
        let st = '';
        if (k.shadowRoot.textContent) st = k.shadowRoot.textContent;
        else if (k.shadowRoot.querySelectorAll) {
          try {
            const parts = [];
            for (const n of k.shadowRoot.querySelectorAll('*')) {
              const t = textOf(n);
              if (t) parts.push(t);
            }
            st = parts.join(' ');
          } catch { /* ignore */ }
        }
        if (st) append(st);
        const deeper = descendantShadowText(k.shadowRoot, depth + 1, budget, visited);
        if (deeper) append(deeper);
      }
      if (k && (k.children && k.children.length)) {
        const sub = descendantShadowText(k, depth + 1, budget, visited);
        if (sub) append(sub);
      }
    }
    return out.join(' ').replace(/\s+/g, ' ').trim();
  }
  function accessibleLabel(el) {
    if (!el || !el.getAttribute) return '';
    const parts = [];
    const root = (el.getRootNode && el.getRootNode()) || el.ownerDocument || document;
    const push = (v) => { const s = String(v || '').replace(/\s+/g, ' ').trim(); if (s) parts.push(s); };
    // 1. aria-labelledby (IDs resolved within root, fallback to ownerDocument)
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      for (const refId of String(labelledBy).split(/\s+/).filter(Boolean)) {
        try {
          const target = (root && root.getElementById ? root.getElementById(refId) : null)
            || (root && root.querySelector ? root.querySelector(`#${(typeof CSS !== 'undefined' && CSS.escape) ? CSS.escape(refId) : refId}`) : null)
            || (el.ownerDocument && el.ownerDocument !== root && el.ownerDocument.getElementById ? el.ownerDocument.getElementById(refId) : null);
          if (target) push(textOf(target));
        } catch { /* ignore */ }
      }
    }
    // 2. Direct attributes (includes alt for <input type="image"> / <img>; NEVER expose sensitive field values!)
    push(el.getAttribute('aria-label'));
    push(el.getAttribute('alt'));
    push(textOf(el));
    push(slottedTextOf(el));
    push(descendantShadowText(el));
    if (!isSensitiveField(el)) push(el.value);
    push(el.getAttribute('placeholder'));
    push(el.getAttribute('title'));
    push(el.getAttribute('name'));
    push(el.getAttribute('formaction'));
    // 3. Descendant <img alt> and <svg><title>
    const scanMedia = (container) => {
      if (!container || !container.querySelectorAll) return;
      try {
        for (const img of container.querySelectorAll('img[alt]')) push(img.getAttribute && img.getAttribute('alt'));
      } catch { /* ignore */ }
      try {
        for (const img of container.querySelectorAll('img')) push(img.getAttribute && img.getAttribute('alt'));
      } catch { /* ignore */ }
      try {
        for (const t of container.querySelectorAll('svg title')) push(textOf(t));
      } catch { /* ignore */ }
      try {
        for (const sv of container.querySelectorAll('svg')) push(sv.getAttribute && sv.getAttribute('aria-label'));
      } catch { /* ignore */ }
    };
    scanMedia(el);
    if (el.shadowRoot) scanMedia(el.shadowRoot);
    // 4. <label for="..."> in same root / ownerDocument
    if (el.id) {
      const esc = (typeof CSS !== 'undefined' && CSS.escape) ? CSS.escape(el.id) : String(el.id).replace(/([^a-zA-Z0-9_-])/g, '\\$1');
      try {
        let lblFor = root && root.querySelector ? root.querySelector(`label[for="${esc}"]`) : null;
        if (!lblFor && el.ownerDocument && el.ownerDocument !== root && el.ownerDocument.querySelector) {
          lblFor = el.ownerDocument.querySelector(`label[for="${esc}"]`);
        }
        if (lblFor) push(textOf(lblFor));
      } catch { /* ignore */ }
    }
    // 5. Enclosing <label> along composed tree
    try {
      let p = composedParent(el);
      let hops = 0;
      while (p && hops < 6) {
        const pt = String(p.tagName || '').toUpperCase();
        if (pt === 'LABEL') { push(textOf(p)); break; }
        if (pt === 'FORM' || pt === 'BODY' || pt === 'HTML') break;
        p = composedParent(p);
        hops++;
      }
    } catch { /* ignore */ }
    return [...new Set(parts)].join(' ').replace(/\s+/g, ' ').trim().slice(0, 240);
  }
  const elementLabel = accessibleLabel;
  const INTERACTIVE_TAGS = new Set(['BUTTON', 'A', 'INPUT', 'SELECT', 'TEXTAREA', 'SUMMARY', 'LABEL']);
  const INTERACTIVE_ROLES = new Set(['button', 'link', 'checkbox', 'radio', 'menuitem', 'switch', 'tab', 'option']);
  function isExplicitInteractiveEl(el) {
    if (!el) return false;
    const tag = String(el.tagName || '').toUpperCase();
    if (INTERACTIVE_TAGS.has(tag)) return true;
    const role = el.getAttribute ? String(el.getAttribute('role') || '').toLowerCase() : '';
    if (INTERACTIVE_ROLES.has(role)) return true;
    if (typeof el.onclick === 'function') return true;
    if (el.hasAttribute && (el.hasAttribute('onclick') || el.hasAttribute('tabindex'))) return true;
    if (el.getAttribute && (el.getAttribute('onclick') !== null || el.getAttribute('tabindex') !== null)) return true;
    return false;
  }
  function isCursorPointerEl(el) {
    if (!el) return false;
    const doc = el.ownerDocument || document;
    const win = (doc && doc.defaultView) || window;
    try {
      const st = win && win.getComputedStyle ? win.getComputedStyle(el) : null;
      return Boolean(st && st.cursor === 'pointer');
    } catch { return false; }
  }
  function destructiveReason(el) {
    if (!el) return '';
    const visited = new Set();
    let cur = el;
    let hops = 0;
    let sawExplicitInteractive = false;
    while (cur && hops <= MAX_DEEP_DEPTH * 2 && !visited.has(cur)) {
      visited.add(cur);
      const tag = String(cur.tagName || '').toUpperCase();
      if (tag === 'BODY' || tag === 'HTML') break;
      if (tag === 'FORM') {
        try {
          const formMeta = [
            cur.getAttribute && cur.getAttribute('action'),
            cur.getAttribute && cur.getAttribute('aria-label'),
            cur.getAttribute && cur.getAttribute('name'),
            cur.id,
          ].filter(Boolean).join(' ').replace(/\s+/g, ' ').trim();
          if (formMeta && DESTRUCTIVE_CLICK_RE.test(formMeta)) return formMeta.slice(0, 80);
        } catch { /* ignore */ }
        break;
      }
      const explicitInteractive = isExplicitInteractiveEl(cur);
      if (explicitInteractive) {
        sawExplicitInteractive = true;
        const own = accessibleLabel(cur);
        if (own && DESTRUCTIVE_CLICK_RE.test(own)) return own.slice(0, 80);
      } else if (!sawExplicitInteractive && isCursorPointerEl(cur)) {
        // cursor:pointer is inherited; climb to topmost contiguous cursor:pointer ancestor within explicit boundary.
        let topPtr = cur;
        let ptrHops = 0;
        while (ptrHops < MAX_DEEP_DEPTH) {
          const parent = composedParent(topPtr);
          if (!parent) break;
          const pt = String(parent.tagName || '').toUpperCase();
          if (pt === 'FORM' || pt === 'BODY' || pt === 'HTML' || isExplicitInteractiveEl(parent)) break;
          if (!isCursorPointerEl(parent)) break;
          topPtr = parent;
          ptrHops++;
        }
        const ptrLbl = accessibleLabel(topPtr);
        if (ptrLbl && DESTRUCTIVE_CLICK_RE.test(ptrLbl)) return ptrLbl.slice(0, 80);
        cur = topPtr;
      } else if (!sawExplicitInteractive && cur === el) {
        // Direct non-interactive target (e.g. drop zone div with explicit label/aria-label).
        const own = accessibleLabel(cur);
        if (own && DESTRUCTIVE_CLICK_RE.test(own)) return own.slice(0, 80);
      }
      try {
        const form = cur.form;
        if (form) {
          const formMeta = [
            form.getAttribute && form.getAttribute('action'),
            form.getAttribute && form.getAttribute('aria-label'),
            form.getAttribute && form.getAttribute('name'),
            form.id,
          ].filter(Boolean).join(' ').replace(/\s+/g, ' ').trim();
          if (formMeta && DESTRUCTIVE_CLICK_RE.test(formMeta)) return formMeta.slice(0, 80);
        }
      } catch { /* ignore */ }
      cur = composedParent(cur);
      hops++;
    }
    return '';
  }
  function hasUnsafeTransform(el, doc) {
    const win = (doc && doc.defaultView) || window;
    const visited = new Set();
    const isSet = (v) => Boolean(v && v !== 'none' && v !== 'auto');
    let cur = el;
    let hops = 0;
    while (cur && hops <= MAX_DEEP_DEPTH * 2 && !visited.has(cur)) {
      visited.add(cur);
      const tag = String(cur.tagName || '').toUpperCase();
      try {
        const st = win && win.getComputedStyle ? win.getComputedStyle(cur) : null;
        if (st) {
          if (isSet(st.transform)) return true;
          if (isSet(st.rotate)) return true;
          if (isSet(st.scale)) return true;
          if (isSet(st.translate)) return true;
          if (isSet(st.offsetPath)) return true;
          if (isSet(st.perspective)) return true;
          if (st.zoom !== undefined && st.zoom !== null && st.zoom !== '') {
            const z = parseFloat(st.zoom);
            if (Number.isFinite(z) && Math.abs(z - 1) > 0.02) return true;
          }
        }
      } catch { /* ignore */ }
      if (typeof cur.offsetWidth === 'number' && cur.offsetWidth > 0 && typeof cur.getBoundingClientRect === 'function') {
        try {
          const r = cur.getBoundingClientRect();
          if (r && r.width > 0 && Math.abs(r.width / cur.offsetWidth - 1) > 0.02) return true;
          if (r && typeof cur.offsetHeight === 'number' && cur.offsetHeight > 0 && r.height > 0 && Math.abs(r.height / cur.offsetHeight - 1) > 0.02) return true;
        } catch { /* ignore */ }
      }
      if (tag === 'HTML') break;
      cur = composedParent(cur);
      hops++;
    }
    return false;
  }
  function deepActiveElement() {
    let cur = document.activeElement;
    const visited = new Set();
    let depth = 0;
    while (cur && depth < MAX_DEEP_DEPTH && !visited.has(cur)) {
      visited.add(cur);
      if (cur.shadowRoot && cur.shadowRoot.activeElement && cur.shadowRoot.activeElement !== cur) {
        cur = cur.shadowRoot.activeElement;
        depth++;
        continue;
      }
      const tag = String(cur.tagName || '').toUpperCase();
      if (tag === 'IFRAME' || tag === 'FRAME') {
        let sameDoc = null;
        try { sameDoc = cur.contentDocument; } catch { sameDoc = null; }
        if (sameDoc && sameDoc.activeElement && sameDoc.activeElement !== cur) {
          cur = sameDoc.activeElement;
          depth++;
          continue;
        }
      }
      break;
    }
    return cur;
  }
  function pointCheckAt(rawX, rawY) {
    let curDoc = document;
    let curX = Number(rawX) || 0;
    let curY = Number(rawY) || 0;
    if (!curDoc || typeof curDoc.elementFromPoint !== 'function') {
      return { ok: false, verified: false, reason: 'document.elementFromPoint unavailable' };
    }
    let cur = curDoc.elementFromPoint(curX, curY);
    if (!cur) return { ok: false, verified: false, reason: 'no element at point' };
    let depth = 0;
    const visited = new Set();
    while (cur) {
      if (visited.has(cur)) break;
      visited.add(cur);
      const tag = String(cur.tagName || '').toUpperCase();
      if (tag === 'FRAME' || tag === 'OBJECT' || tag === 'EMBED') {
        return { ok: false, verified: false, crossOriginFrame: true, reason: `embedded ${tag.toLowerCase()} at point` };
      }
      if (tag === 'IFRAME') {
        let sameOriginDoc = null;
        try { sameOriginDoc = cur.contentDocument; } catch { sameOriginDoc = null; }
        if (!sameOriginDoc || typeof sameOriginDoc.elementFromPoint !== 'function') {
          return { ok: false, verified: false, crossOriginFrame: true, reason: 'cross-origin iframe at point' };
        }
        if (depth >= MAX_DEEP_DEPTH) {
          return { ok: false, verified: false, depthExceeded: true, reason: `max point-check depth exceeded (${MAX_DEEP_DEPTH})` };
        }
        if (hasUnsafeTransform(cur, curDoc)) {
          return { ok: false, verified: false, reason: 'transformed iframe cannot be reliably point-checked' };
        }
        const rect = cur.getBoundingClientRect ? cur.getBoundingClientRect() : { left: 0, top: 0 };
        const win = curDoc.defaultView || window;
        let borderL = Number(cur.clientLeft) || 0;
        let borderT = Number(cur.clientTop) || 0;
        let padL = 0;
        let padT = 0;
        try {
          const st = win && win.getComputedStyle ? win.getComputedStyle(cur) : null;
          if (st) {
            const bl = parseFloat(st.borderLeftWidth);
            const bt = parseFloat(st.borderTopWidth);
            if (Number.isFinite(bl)) borderL = bl;
            if (Number.isFinite(bt)) borderT = bt;
            padL = parseFloat(st.paddingLeft) || 0;
            padT = parseFloat(st.paddingTop) || 0;
          }
        } catch { /* ignore */ }
        curX = curX - (Number(rect.left) || 0) - borderL - padL;
        curY = curY - (Number(rect.top) || 0) - borderT - padT;
        curDoc = sameOriginDoc;
        depth++;
        const nextEl = curDoc.elementFromPoint(curX, curY);
        if (!nextEl) return { ok: false, verified: false, reason: 'no element at point inside iframe' };
        cur = nextEl;
        continue;
      }
      if (cur.shadowRoot && typeof cur.shadowRoot.elementFromPoint === 'function') {
        const inner = cur.shadowRoot.elementFromPoint(curX, curY);
        if (inner && inner !== cur) {
          if (depth >= MAX_DEEP_DEPTH) {
            return { ok: false, verified: false, depthExceeded: true, reason: `max point-check depth exceeded (${MAX_DEEP_DEPTH})` };
          }
          cur = inner;
          depth++;
          continue;
        }
      }
      break;
    }
    const finalTag = cur ? String(cur.tagName || '').toUpperCase() : '';
    if (!cur || finalTag === 'IFRAME' || finalTag === 'FRAME' || finalTag === 'OBJECT' || finalTag === 'EMBED') {
      return { ok: false, verified: false, crossOriginFrame: finalTag !== '', reason: 'unverifiable embedded element at point' };
    }
    const dReason = destructiveReason(cur);
    return { ok: true, verified: true, destructive: Boolean(dReason), label: dReason || '', depth };
  }
  function isHostAllowedForContent(rawUrl, msg) {
    if (!G) return /^https?:\/\//i.test(String(rawUrl || ''));
    const nav = G.validateNavUrl(rawUrl);
    if (!nav.ok) return false;
    if (G.isProtectedHost(nav.host)) return false;
    const scopeHosts = Array.isArray(msg && msg.scopeHosts) ? msg.scopeHosts : null;
    if (!scopeHosts) return true;
    if (G.isHostInScope(nav.host, scopeHosts)) return true;
    return Boolean(msg && msg.freeBrowse === true && !G.isProtectedHost(nav.host));
  }
  function performAct(msg) {
    const op = String(msg.op || '').toLowerCase();
    showHud(op + (msg.id ? ' ' + msg.id : (msg.label ? ' "' + String(msg.label).slice(0, 20) + '"' : '')));
    let el = null;
    if (msg.selector) { try { el = queryAllDeep(String(msg.selector))[0] || null; } catch { el = null; } }
    if (!el && msg.id) el = elById(msg.id);
    if (!el && msg.label) el = findElementByLabel(msg.label);
    try {
      if (op === 'click') {
        if (!el) return { ok: false, error: 'element not found' };
        const dReason = destructiveReason(el);
        if (dReason) {
          return { ok: false, error: `Refused destructive/financial click ("${dReason.slice(0, 60)}") -- requires explicit human action` };
        }
        el.scrollIntoView({ block: 'center' });
        el.click();
      }
      else if (op === 'type' || op === 'fill') { if (!el) return { ok: false, error: 'element not found' }; setInputValue(el, String(msg.value == null ? '' : msg.value)); }
      else if (op === 'select') { if (!el) return { ok: false, error: 'element not found' }; el.value = String(msg.value == null ? '' : msg.value); el.dispatchEvent(new Event('change', { bubbles: true })); }
      else if (op === 'press') {
        const key = String(msg.key || 'Enter');
        const kLow = key.toLowerCase();
        const node = el || deepActiveElement() || document.body;
        if (kLow === 'enter' || key === ' ' || kLow === 'space' || kLow === 'spacebar') {
          const dReason = destructiveReason(node);
          if (dReason) {
            return { ok: false, error: `Refused destructive/financial key press (${key} on "${dReason.slice(0, 60)}") -- requires explicit human action` };
          }
          try {
            const form = node.form || (node.closest && node.closest('form'));
            if (form) {
              const submitSel = 'button[type="submit"],button:not([type]),input[type="submit"]';
              const directSubmits = form.querySelectorAll ? [...form.querySelectorAll(submitSel)] : [];
              const deepSubmits = queryAllDeep(submitSel, form);
              const submits = [...new Set([...directSubmits, ...deepSubmits])];
              for (const sb of submits) {
                const sr = destructiveReason(sb);
                if (sr) {
                  return { ok: false, error: `Refused destructive/financial form submit via ${key} ("${sr.slice(0, 60)}") -- requires explicit human action` };
                }
              }
            }
          } catch { /* ignore */ }
        }
        node.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));
        node.dispatchEvent(new KeyboardEvent('keyup', { key, bubbles: true }));
      }
      else if (op === 'hover') { if (!el) return { ok: false, error: 'element not found' }; el.dispatchEvent(new MouseEvent('mouseover', { bubbles: true })); }
      else if (op === 'scroll') { window.scrollBy(0, Number(msg.deltaY) || 500); }
      else if (op === 'rightclick') { if (!el) return { ok: false, error: 'element not found' }; el.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true })); }
      else if (op === 'focus') { if (!el) return { ok: false, error: 'element not found' }; el.focus(); }
      else if (op === 'clear') { if (!el) return { ok: false, error: 'element not found' }; setInputValue(el, ''); }
      else if (op === 'check' || op === 'uncheck') {
        if (!el) return { ok: false, error: 'element not found' };
        const dReason = destructiveReason(el);
        if (dReason) {
          return { ok: false, error: `Refused destructive/financial ${op} ("${dReason.slice(0, 60)}") -- requires explicit human action` };
        }
        const want = op === 'check';
        if (Boolean(el.checked) !== want) el.click();
      }
      else if (op === 'back') {
        if (G && G.isProtectedHost(location.hostname)) return { ok: false, error: 'Refused history back on protected host' };
        history.back();
      }
      else if (op === 'forward') {
        if (G && G.isProtectedHost(location.hostname)) return { ok: false, error: 'Refused history forward on protected host' };
        history.forward();
      }
      else if (op === 'reload') {
        if (G && G.isProtectedHost(location.hostname)) return { ok: false, error: 'Refused reload on protected host' };
        location.reload();
      }
      else if (op === 'text') {
        if (!el) return { ok: false, error: 'element not found' };
        if (isSensitiveField(el)) return { ok: true, op, text: '', sensitive: true, valueState: sensitiveValueState(el) };
        return { ok: true, op, text: (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().slice(0, 2000) };
      }
      else if (op === 'drag') {
        const to = elById(msg.to) || (msg.toSelector ? (() => { try { return queryAllDeep(String(msg.toSelector))[0] || null; } catch { return null; } })() : null);
        if (!el || !to) return { ok: false, error: 'drag needs a source and a target element' };
        const dSrc = destructiveReason(el);
        const dDst = destructiveReason(to);
        if (dSrc || dDst) {
          return { ok: false, error: `Refused destructive/financial drag ("${(dDst || dSrc).slice(0, 60)}") -- requires explicit human action` };
        }
        const r1 = el.getBoundingClientRect(); const r2 = to.getBoundingClientRect();
        const fire = (node, type, x, y) => node.dispatchEvent(new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y }));
        fire(el, 'mousedown', r1.left + r1.width / 2, r1.top + r1.height / 2);
        fire(to, 'mousemove', r2.left + r2.width / 2, r2.top + r2.height / 2);
        fire(to, 'mouseup', r2.left + r2.width / 2, r2.top + r2.height / 2);
      }
      else if (op === 'navigate') {
        const u = String(msg.url || '');
        if (!/^https?:\/\//i.test(u)) return { ok: false, error: 'navigate requires an http(s) url' };
        if (!isHostAllowedForContent(u, msg)) return { ok: false, error: 'Scope Guard: navigate destination blocked' };
        location.href = u;
      }
      else return { ok: false, error: 'unknown op ' + op };
    } catch (e) { return { ok: false, error: String((e && e.message) || e) }; }
    return { ok: true, op, ui: msg.skipSnapshot ? undefined : buildSnapshot({ limit: 80 }) };
  }
  async function runBatch(steps, settleMs, scopeCtx = {}) {
    __batchAbortCode = '';
    const list = Array.isArray(steps) ? steps.slice(0, 15) : [];
    const delay = Math.max(0, Math.min(MAX_BATCH_SETTLE_MS, Number(settleMs) || 120));
    const startHost = String(location.hostname || '').toLowerCase();
    const results = [];
    for (let i = 0; i < list.length; i++) {
      if (__batchAbortCode) {
        return { ok: false, code: __batchAbortCode, failedIndex: i, completed: i, total: list.length, error: `batch halted: ${__batchAbortCode}`, results, ui: buildSnapshot({ limit: 100 }) };
      }
      const curHost = String(location.hostname || '').toLowerCase();
      if (curHost !== startHost) {
        if (!isHostAllowedForContent(location.href, scopeCtx)) {
          results.push({ index: i, ok: false, error: `batch halted: navigated out of scope (${curHost})` });
          return { ok: false, failedIndex: i, completed: i, total: list.length, error: `batch halted: host changed to ${curHost}`, results, ui: buildSnapshot({ limit: 100 }) };
        }
      }
      const st = list[i];
      if (!st || typeof st !== 'object') {
        results.push({ index: i, ok: false, error: 'invalid step object' });
        return { ok: false, failedIndex: i, completed: i, total: list.length, results, ui: buildSnapshot({ limit: 100 }) };
      }
      const op = String(st.op || '').toLowerCase();
      if (op === 'js' || op === 'trusted-click' || op === 'trusted-type' || op === 'file-upload') {
        results.push({ index: i, op, ok: false, error: `${op} is not allowed inside batch` });
        return { ok: false, failedIndex: i, completed: i, total: list.length, error: `${op} is not allowed inside batch`, results, ui: buildSnapshot({ limit: 100 }) };
      }
      let res;
      if (op === 'wait') res = await waitForCondition(st);
      else res = performAct({ ...st, scopeHosts: scopeCtx.scopeHosts, freeBrowse: scopeCtx.freeBrowse, skipSnapshot: true });
      results.push({ index: i, op, ok: Boolean(res && res.ok), error: res && !res.ok ? res.error : undefined });
      if (!res || !res.ok) {
        return { ok: false, failedIndex: i, completed: i, total: list.length, error: (res && res.error) || 'step failed', results, ui: buildSnapshot({ limit: 100 }) };
      }
      if (delay > 0 && i < list.length - 1) await new Promise((r) => setTimeout(r, delay));
    }
    return { ok: true, completed: list.length, total: list.length, results, ui: buildSnapshot({ limit: 120 }) };
  }

  // ---- On-page HUD (OUB-COOKIE): a small badge so the person sees when the agent is driving. ----
  let __hudTimer = null;
  function ensureHud() {
    let hud = document.getElementById('__oub_hud');
    if (hud) return hud;
    hud = document.createElement('div');
    hud.id = '__oub_hud';
    hud.setAttribute('aria-hidden', 'true');
    hud.style.cssText = 'position:fixed;z-index:2147483647;top:10px;right:10px;padding:4px 8px;border-radius:6px;font:12px/1.4 system-ui,sans-serif;background:#0b1220;color:#e6edf7;opacity:0;transition:opacity .15s;pointer-events:none;box-shadow:0 2px 8px rgba(0,0,0,.35)';
    hud.textContent = 'OUB';
    try { (document.documentElement || document.body).appendChild(hud); } catch { /* ignore */ }
    return hud;
  }
  function showHud(text, ms) {
    const hud = ensureHud();
    hud.textContent = 'OUB ' + String(text || '').slice(0, 60);
    hud.style.opacity = '1';
    if (__hudTimer) clearTimeout(__hudTimer);
    __hudTimer = setTimeout(() => { hud.style.opacity = '0'; }, Number(ms) || 1500);
  }
  function hideHud() { const hud = document.getElementById('__oub_hud'); if (hud) hud.style.opacity = '0'; }

  // Read the mail tab: pull OTP codes and verification links from the current page (no network).
  function extractMail() {
    const text = ((document.body && document.body.innerText) || '') + '\n' + (document.documentElement ? document.documentElement.innerHTML.slice(0, 200000) : '');
    const codes = new Set();
    for (const m of text.matchAll(/(?:code|otp|pin|verification|verify)[^0-9]{0,24}(\d{4,8})\b/gi)) codes.add(m[1]);
    for (const m of text.matchAll(/\b(\d{6})\b/g)) codes.add(m[1]);
    const links = new Set();
    for (const m of text.matchAll(/https?:\/\/[^\s"'<>)]+/gi)) {
      const u = m[0].replace(/[.,;]+$/, '');
      if (/unsubscribe|privacy|terms|logo|\.png|\.jpg|\.css/i.test(u)) continue;
      if (/verif|confirm|reset|token|activate|magic|otp|code|login|signin/i.test(u)) links.add(u);
    }
    return { ok: true, op: 'mail', url: location.href, subject: document.title || '', codes: [...codes].slice(0, 10), links: [...links].slice(0, 10) };
  }

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || typeof msg !== 'object') return false;
    if (msg.type === 'oub-mail') { sendResponse(extractMail()); return false; }
    if (msg.type === 'oub-hud') { if (msg.show === false) hideHud(); else showHud(msg.text || 'active', msg.ms); sendResponse({ ok: true }); return false; }
    if (msg.type === 'oub-snapshot') { sendResponse(buildSnapshot(msg)); return false; }
    if (msg.type === 'oub-read') { sendResponse(buildRead()); return false; }
    if (msg.type === 'oub-sources') { sendResponse(collectSources()); return false; }
    if (msg.type === 'oub-som-show') { sendResponse(showSomOverlay(msg.limit)); return false; }
    if (msg.type === 'oub-som-hide') { hideSomOverlay(); sendResponse({ ok: true }); return false; }
    if (msg.type === 'oub-wait') { waitForCondition(msg).then((r) => sendResponse(r)); return true; }
    if (msg.type === 'oub-cancel-op') {
      const code = msg.code || 'ACTION_CANCELLED';
      if (msg.actionId && __activeWaits.has(String(msg.actionId))) {
        __activeWaits.get(String(msg.actionId)).cancel(code);
      } else {
        __batchAbortCode = code;
        for (const w of __activeWaits.values()) w.cancel(code);
      }
      sendResponse({ ok: true });
      return false;
    }
    if (msg.type === 'oub-batch') { runBatch(msg.steps, msg.settleMs, { scopeHosts: msg.scopeHosts, freeBrowse: msg.freeBrowse }).then((r) => sendResponse(r)); return true; }
    if (msg.type === 'oub-point-check') {
      sendResponse(pointCheckAt(msg.x, msg.y));
      return false;
    }
    if (msg.type === 'oub-act') { sendResponse(performAct(msg)); return false; }
    if (msg.type === 'oub-collect-auth') {
      const reqId = Math.random().toString(36).slice(2, 10);
      let done = false;
      const finish = (data) => {
        if (done) return;
        done = true;
        window.removeEventListener('message', onReply);
        clearTimeout(timer);
        const d = data || { authorization: '', extraHeaders: {} };
        d.storage = snapshotStorage();
        sendResponse(d);
      };
      const onReply = (ev) => {
        if (ev.source !== window || !ev.data || ev.data.__OUB_AUTH_REPLY__ !== true || ev.data.reqId !== reqId) return;
        finish({
          authorization: ev.data.authorization || '',
          extraHeaders: ev.data.extraHeaders || {},
          hostTokens: ev.data.hostTokens && typeof ev.data.hostTokens === 'object' ? ev.data.hostTokens : {},
        });
      };
      window.addEventListener('message', onReply);
      const timer = setTimeout(() => finish({ authorization: '', extraHeaders: {} }), 350);
      try { window.postMessage({ __OUB_GET_AUTH__: true, reqId }, '*'); } catch { finish(); }
      return true;
    }
    if (msg.type === 'oub-apply-storage') {
      const st = msg.storage && typeof msg.storage === 'object' ? msg.storage : {};
      let applied = 0;
      for (const [name, store] of [['local', window.localStorage], ['session', window.sessionStorage]]) {
        try {
          if (!store) continue;
          store.clear();
          const entries = st[name] && typeof st[name] === 'object' ? st[name] : {};
          for (const [k, v] of Object.entries(entries)) {
            store.setItem(k, String(v));
            applied++;
          }
        } catch { /* ignore */ }
      }
      sendResponse({ ok: true, applied });
      return false;
    }
    if (msg.type === 'oub-clear-storage') {
      try { window.localStorage.clear(); } catch { /* ignore */ }
      try { window.sessionStorage.clear(); } catch { /* ignore */ }
      sendResponse({ ok: true });
      return false;
    }
    if (msg.type === 'oub-fill-email') {
      const email = String(msg.email || '').trim();
      if (!email) { sendResponse({ ok: false, error: 'empty email' }); return false; }
      const sels = [
        'input[type="email"]',
        'input[autocomplete="email"]',
        'input[name*="email" i]',
        'input[id*="email" i]',
        'input[placeholder*="email" i]',
        'input[name="username"]',
        'input[autocomplete="username"]',
      ];
      let target = null;
      for (const sel of sels) {
        const list = document.querySelectorAll(sel);
        for (const el of list) {
          if (el && !el.disabled && !el.readOnly && el.offsetParent !== null) { target = el; break; }
        }
        if (target) break;
      }
      if (!target) { sendResponse({ ok: false, error: 'No visible email field found on this page' }); return false; }
      try {
        target.focus();
        const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
        if (proto && proto.set) proto.set.call(target, email);
        else target.value = email;
        target.dispatchEvent(new Event('input', { bubbles: true }));
        target.dispatchEvent(new Event('change', { bubbles: true }));
        sendResponse({ ok: true, field: target.name || target.id || target.type || 'email' });
      } catch {
        sendResponse({ ok: false, error: 'Failed to fill email input' });
      }
      return false;
    }
    if (msg.type === 'oub-fill-creds') {
      const setVal = (el, val) => {
        el.focus();
        const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
        if (proto && proto.set) proto.set.call(el, val);
        else el.value = val;
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
      };
      const pickVis = (sels) => {
        for (const sel of sels) {
          for (const el of document.querySelectorAll(sel)) {
            if (el && !el.disabled && !el.readOnly && el.offsetParent !== null) return el;
          }
        }
        return null;
      };
      const fields = [];
      const emailOrUser = String(msg.email || msg.username || '').trim();
      const pw = String(msg.password || '');
      if (emailOrUser) {
        const el = pickVis([
          'input[type="email"]', 'input[autocomplete="email"]', 'input[name*="email" i]',
          'input[id*="email" i]', 'input[placeholder*="email" i]', 'input[name="username"]',
          'input[autocomplete="username"]', 'input[id*="user" i]',
        ]);
        if (el) { setVal(el, emailOrUser); fields.push(el.name || el.id || 'email'); }
      }
      if (pw) {
        const pwInputs = [...document.querySelectorAll('input[type="password"]')]
          .filter((el) => el && !el.disabled && !el.readOnly && el.offsetParent !== null);
        for (const el of pwInputs.slice(0, 2)) {
          setVal(el, pw);
          fields.push(el.name || el.id || 'password');
        }
      }
      sendResponse(fields.length ? { ok: true, fields } : { ok: false, error: 'No visible email/password inputs found' });
      return false;
    }
    return false;
  });
})();
