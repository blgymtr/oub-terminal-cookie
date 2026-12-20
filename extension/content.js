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
  function buildSnapshot() {
    const sel = 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[onclick],[contenteditable="true"]';
    let els = [];
    try { els = [...document.querySelectorAll(sel)].filter(isVisible).slice(0, 200); } catch { els = []; }
    const items = els.map((el) => ({
      id: ensureId(el),
      tag: el.tagName.toLowerCase(),
      type: (el.getAttribute('type') || '').slice(0, 20),
      name: (el.getAttribute('name') || el.id || '').slice(0, 60),
      text: (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').replace(/\s+/g, ' ').trim().slice(0, 80),
      href: el.tagName === 'A' ? (el.getAttribute('href') || '').slice(0, 200) : '',
      disabled: !!el.disabled,
    }));
    return { ok: true, url: location.href, title: document.title, count: items.length, items };
  }
  function buildRead() {
    const text = (document.body && document.body.innerText || '').replace(/\s+/g, ' ').trim();
    let headings = [];
    try { headings = [...document.querySelectorAll('h1,h2,h3')].slice(0, 30).map((h) => (h.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 120)).filter(Boolean); } catch { /* ignore */ }
    return { ok: true, url: location.href, title: document.title, headings, text: text.slice(0, 4000) };
  }
  function elById(id) {
    if (!id) return null;
    try { const q = document.querySelector(`[data-oub-id="${String(id).replace(/["\\]/g, '')}"]`); if (q) return q; } catch { /* ignore */ }
    return document.getElementById(String(id));
  }
  function setInputValue(node, val) {
    node.focus();
    const proto = node instanceof window.HTMLTextAreaElement
      ? Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')
      : Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
    if (proto && proto.set) proto.set.call(node, val); else node.value = val;
    node.dispatchEvent(new Event('input', { bubbles: true }));
    node.dispatchEvent(new Event('change', { bubbles: true }));
  }
  const DESTRUCTIVE_CLICK_RE = /\b(delete\s+(?:my\s+)?account|close\s+(?:my\s+)?account|deactivate\s+account|delete\s+(?:org|organization|workspace|team|project|all)|wipe\s+all|purge\s+all|permanently\s+delete|terminate\s+account|confirm\s+purchase|place\s+order|complete\s+order|pay\s+now|send\s+payment|wire\s+transfer|transfer\s+funds|withdraw\s+all|revoke\s+all)\b/i;
  function elementLabel(el) {
    return [el.innerText, el.value, el.getAttribute('aria-label'), el.getAttribute('title'), el.getAttribute('name')]
      .filter(Boolean).join(' ').replace(/\s+/g, ' ').trim().slice(0, 160);
  }
  function performAct(msg) {
    const op = String(msg.op || '');
    showHud(op + (msg.id ? ' ' + msg.id : ''));
    let el = null;
    if (msg.selector) { try { el = document.querySelector(String(msg.selector)); } catch { el = null; } }
    if (!el && msg.id) el = elById(msg.id);
    try {
      if (op === 'click') {
        if (!el) return { ok: false, error: 'element not found' };
        const lbl = elementLabel(el);
        if (DESTRUCTIVE_CLICK_RE.test(lbl)) {
          return { ok: false, error: `Refused destructive/financial click ("${lbl.slice(0, 60)}") -- requires explicit human action` };
        }
        el.scrollIntoView({ block: 'center' });
        el.click();
      }
      else if (op === 'type') { if (!el) return { ok: false, error: 'element not found' }; setInputValue(el, String(msg.value == null ? '' : msg.value)); }
      else if (op === 'select') { if (!el) return { ok: false, error: 'element not found' }; el.value = String(msg.value == null ? '' : msg.value); el.dispatchEvent(new Event('change', { bubbles: true })); }
      else if (op === 'press') { const node = el || document.activeElement || document.body; node.dispatchEvent(new KeyboardEvent('keydown', { key: String(msg.key || 'Enter'), bubbles: true })); node.dispatchEvent(new KeyboardEvent('keyup', { key: String(msg.key || 'Enter'), bubbles: true })); }
      else if (op === 'hover') { if (!el) return { ok: false, error: 'element not found' }; el.dispatchEvent(new MouseEvent('mouseover', { bubbles: true })); }
      else if (op === 'scroll') { window.scrollBy(0, Number(msg.deltaY) || 500); }
      else if (op === 'rightclick') { if (!el) return { ok: false, error: 'element not found' }; el.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true })); }
      else if (op === 'focus') { if (!el) return { ok: false, error: 'element not found' }; el.focus(); }
      else if (op === 'clear') { if (!el) return { ok: false, error: 'element not found' }; setInputValue(el, ''); }
      else if (op === 'text') { if (!el) return { ok: false, error: 'element not found' }; return { ok: true, op, text: (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().slice(0, 2000) }; }
      else if (op === 'drag') {
        const to = elById(msg.to) || (msg.toSelector ? (() => { try { return document.querySelector(String(msg.toSelector)); } catch { return null; } })() : null);
        if (!el || !to) return { ok: false, error: 'drag needs a source and a target element' };
        const r1 = el.getBoundingClientRect(); const r2 = to.getBoundingClientRect();
        const fire = (node, type, x, y) => node.dispatchEvent(new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y }));
        fire(el, 'mousedown', r1.left + r1.width / 2, r1.top + r1.height / 2);
        fire(to, 'mousemove', r2.left + r2.width / 2, r2.top + r2.height / 2);
        fire(to, 'mouseup', r2.left + r2.width / 2, r2.top + r2.height / 2);
      }
      else if (op === 'navigate') {
        const u = String(msg.url || '');
        if (!/^https?:\/\//i.test(u)) return { ok: false, error: 'navigate requires an http(s) url' };
        location.href = u;
      }
      else return { ok: false, error: 'unknown op ' + op };
    } catch (e) { return { ok: false, error: String((e && e.message) || e) }; }
    return { ok: true, op, ui: buildSnapshot() };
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

  // ---- Agent (MCP) page operations: integer ids, accessibility names, rects, robust targets. ----
  let __aidSeq = 0;
  const __aidMap = new WeakMap();
  function aidOf(el) {
    let id = __aidMap.get(el);
    if (!id) { id = ++__aidSeq; __aidMap.set(el, id); el.setAttribute('data-oub-aid', String(id)); }
    return id;
  }
  function aidEl(id) {
    if (id === undefined || id === null || id === '') return null;
    const n = String(id).replace(/["\\]/g, '');
    try { return document.querySelector('[data-oub-aid="' + n + '"]'); } catch { return null; }
  }
  function isVis(el) {
    if (!el || !el.getBoundingClientRect) return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    if (r.bottom < -200 || r.top > (window.innerHeight || 0) + 2000) return false;
    let s;
    try { s = getComputedStyle(el); } catch { return true; }
    return s.visibility !== 'hidden' && s.display !== 'none' && s.opacity !== '0';
  }
  const AGENT_SEL = 'a[href],button,input,select,textarea,summary,[role="button"],[role="link"],[role="checkbox"],[role="radio"],[role="tab"],[role="menuitem"],[role="combobox"],[role="textbox"],[onclick],[contenteditable="true"]';
  function agentRole(el) {
    const explicit = (el.getAttribute('role') || '').trim().toLowerCase();
    if (explicit) return explicit;
    const tag = el.tagName.toLowerCase();
    if (tag === 'a') return 'link';
    if (tag === 'button' || tag === 'summary') return 'button';
    if (tag === 'select') return 'combobox';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'input') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      if (['button', 'submit', 'reset', 'image'].includes(t)) return 'button';
      if (t === 'checkbox' || t === 'radio') return t;
      return 'textbox';
    }
    if (el.isContentEditable) return 'textbox';
    return 'generic';
  }
  function agentName(el) {
    const raw = el.getAttribute('aria-label')
      || (el.labels && el.labels[0] && el.labels[0].innerText)
      || el.innerText
      || el.value
      || el.getAttribute('placeholder')
      || el.getAttribute('title')
      || el.getAttribute('alt')
      || el.getAttribute('name')
      || '';
    return String(raw).replace(/\s+/g, ' ').trim().slice(0, 120);
  }
  function agentCandidates() {
    let els = [];
    try { els = [...document.querySelectorAll(AGENT_SEL)].filter(isVis); } catch { els = []; }
    return els;
  }
  function agentSnapshot(limit) {
    const max = Math.min(Math.max(Number(limit) || 120, 1), 200);
    const els = agentCandidates().slice(0, max);
    const items = els.map((el) => {
      const r = el.getBoundingClientRect();
      return {
        id: aidOf(el),
        role: agentRole(el),
        tag: el.tagName.toLowerCase(),
        type: (el.getAttribute('type') || '').slice(0, 20),
        name: agentName(el),
        href: el.tagName === 'A' ? String(el.getAttribute('href') || '').slice(0, 200) : undefined,
        disabled: !!el.disabled,
        checked: (el.tagName === 'INPUT' && (el.type === 'checkbox' || el.type === 'radio')) ? !!el.checked : undefined,
        rect: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)],
      };
    });
    return { ok: true, url: location.href, title: document.title, count: items.length, items };
  }
  function agentResolve(msg) {
    if (msg.id !== undefined && msg.id !== null && msg.id !== '') {
      const el = aidEl(msg.id);
      if (el) return el;
    }
    if (msg.selector) {
      try { const el = document.querySelector(String(msg.selector)); if (el) return el; } catch { /* ignore */ }
    }
    const text = String(msg.text || '').trim().toLowerCase();
    if (text) {
      const els = agentCandidates();
      let partial = null;
      for (const el of els) {
        const nm = agentName(el).toLowerCase();
        if (nm === text) return el;
        if (!partial && nm.includes(text)) partial = el;
      }
      if (partial) return partial;
      for (const el of els) {
        if (String(el.value || '').trim().toLowerCase() === text) return el;
      }
    }
    return null;
  }
  function agentContext() {
    const textOf = (node) => String((node && node.innerText) || '').replace(/\s+/g, ' ').trim();
    let primary = null;
    for (const sel of ['main', 'article', '[role="main"]', '#content', '#main', '.content']) {
      try { const el = document.querySelector(sel); if (el && textOf(el).length > 60) { primary = el; break; } } catch { /* ignore */ }
    }
    if (!primary) primary = document.body || document.documentElement;
    const text = textOf(primary).slice(0, 12000);
    const headings = [];
    try {
      for (const h of [...document.querySelectorAll('h1,h2,h3')].slice(0, 30)) {
        const t = textOf(h).slice(0, 140);
        if (t) headings.push(t);
      }
    } catch { /* ignore */ }
    const drafts = [];
    try {
      for (const el of [...document.querySelectorAll('textarea,input')].slice(0, 200)) {
        const t = (el.getAttribute('type') || 'text').toLowerCase();
        if (['password', 'hidden', 'file', 'checkbox', 'radio', 'submit', 'button'].includes(t)) continue;
        if (!isVis(el)) continue;
        const v = String(el.value || '');
        if (!v.trim()) continue;
        drafts.push({ tag: el.tagName.toLowerCase(), name: (el.getAttribute('name') || el.id || '').slice(0, 60), chars: v.length, text: v.slice(0, 600) });
      }
    } catch { /* ignore */ }
    const low = (location.href + ' ' + document.title + ' ' + text.slice(0, 1200)).toLowerCase();
    let pageType = 'other';
    if (/sign in|log in|login|signin|sign-in/.test(low) && document.querySelector('input[type="password"]')) pageType = 'login';
    else if (/sign up|register|create account|signup/.test(low)) pageType = 'signup';
    else if (/checkout|payment|billing/.test(low)) pageType = 'checkout';
    else if (/settings|preferences|account settings/.test(low)) pageType = 'settings';
    else if (/dashboard|overview|admin/.test(low)) pageType = 'dashboard';
    else if (/article|blog|news|post/.test(low)) pageType = 'article';
    else if (document.querySelector('form')) pageType = 'form';
    return { ok: true, url: location.href, title: document.title, pageType, readQuality: text.length > 300 ? 'high' : 'low', headings, text, drafts };
  }
  function agentStorage() {
    const grab = (store) => {
      const out = {};
      try {
        if (!store) return out;
        for (let i = 0; i < Math.min(store.length, 100); i++) {
          const k = store.key(i);
          if (!k) continue;
          out[k] = String(store.getItem(k) || '').slice(0, 6000);
        }
      } catch { /* ignore */ }
      return out;
    };
    return { ok: true, url: location.href, local: grab(window.localStorage), session: grab(window.sessionStorage) };
  }
  function agentScroll(msg) {
    const dir = String(msg.direction || 'down').toLowerCase();
    const amt = Number(msg.amount) || 500;
    const el = (msg.id !== undefined || msg.selector) ? agentResolve(msg) : null;
    if (el) { try { el.scrollIntoView({ block: 'center' }); } catch { /* ignore */ } return { ok: true, op: 'scroll', scrolledIntoView: true }; }
    if (dir === 'top') window.scrollTo(0, 0);
    else if (dir === 'bottom') window.scrollTo(0, document.body.scrollHeight);
    else if (dir === 'up') window.scrollBy(0, -amt);
    else window.scrollBy(0, amt);
    return { ok: true, op: 'scroll', y: Math.round(window.scrollY) };
  }
  function agentDrag(msg) {
    const src = agentResolve({ id: msg.fromId, text: msg.fromText, selector: msg.fromSelector });
    const dst = agentResolve({ id: msg.toId, text: msg.toText, selector: msg.toSelector });
    let x1 = Number(msg.fromX), y1 = Number(msg.fromY), x2 = Number(msg.toX), y2 = Number(msg.toY);
    let target = src;
    if (src) { const r = src.getBoundingClientRect(); if (!Number.isFinite(x1)) x1 = r.left + r.width / 2; if (!Number.isFinite(y1)) y1 = r.top + r.height / 2; }
    if (dst) { const r = dst.getBoundingClientRect(); if (!Number.isFinite(x2)) x2 = r.left + r.width / 2; if (!Number.isFinite(y2)) y2 = r.top + r.height / 2; }
    if (dst) target = dst;
    if (![x1, y1, x2, y2].every(Number.isFinite)) return { ok: false, error: 'drag needs source and target elements or coordinates' };
    const fire = (node, type, x, y) => { if (node) node.dispatchEvent(new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y, button: 0 })); };
    fire(src || document.elementFromPoint(x1, y1), 'mousedown', x1, y1);
    const steps = 6;
    for (let i = 1; i <= steps; i++) {
      const mx = x1 + ((x2 - x1) * i) / steps;
      const my = y1 + ((y2 - y1) * i) / steps;
      fire(document.elementFromPoint(mx, my) || target, 'mousemove', mx, my);
    }
    fire(target, 'mouseup', x2, y2);
    return { ok: true, op: 'drag', from: [Math.round(x1), Math.round(y1)], to: [Math.round(x2), Math.round(y2)] };
  }
  // Passive page audit snapshot: response headers (same-origin GET), DOM forms/scripts/resources.
  // Runs only when the user clicks "Run Scan" in the side panel (read-only, in-scope tab only).
  async function agentAuditPage() {
    const headers = {};
    try {
      const res = await fetch(location.href, { method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'follow' });
      res.headers.forEach((v, k) => { headers[String(k).toLowerCase()] = String(v).slice(0, 1200); });
    } catch (e) { /* headers unavailable (CSP/connect/opaque) */ }
    const abs = (raw) => { try { return new URL(String(raw || ''), location.href).href; } catch { return ''; } };
    const links = [];
    try {
      for (const a of [...document.querySelectorAll('a[href]')].slice(0, 300)) {
        const href = a.getAttribute('href') || '';
        if (!href || /^(javascript:|data:|blob:|mailto:|tel:)/i.test(href)) continue;
        links.push(href.slice(0, 500));
      }
    } catch { /* ignore */ }
    const forms = [];
    try {
      for (const f of [...document.querySelectorAll('form')].slice(0, 60)) {
        const actionAttr = f.getAttribute('action') || '';
        const action = actionAttr ? abs(actionAttr) : location.href;
        const method = (f.getAttribute('method') || 'GET').toUpperCase();
        const inputs = [...f.querySelectorAll('input,button,textarea,select')];
        const hasPassword = inputs.some((el) => (el.getAttribute('type') || '').toLowerCase() === 'password');
        const csrfInputs = inputs.filter((el) => /csrf|xsrf|authenticity|_token|token/i.test([el.getAttribute('name'), el.id].filter(Boolean).join(' '))).length;
        forms.push({ action, method, hasPassword, csrfInputs, hasSessionContext: (String(document.cookie || '').length > 0) || hasPassword });
      }
    } catch { /* ignore */ }
    const scripts = [];
    const inlineScripts = [];
    let inlineTotal = 0;
    try {
      for (const s of [...document.scripts].slice(0, 120)) {
        if (s.src) scripts.push({ src: s.src, integrity: s.getAttribute('integrity') || '' });
        else {
          const t = s.textContent || '';
          if (inlineTotal + t.length <= 150000) { inlineScripts.push(t.slice(0, 24000)); inlineTotal += t.length; }
        }
      }
    } catch { /* ignore */ }
    const resources = [];
    try {
      const seen = new Set();
      for (const e of performance.getEntriesByType('resource').slice(0, 300)) {
        if (e && e.name && !seen.has(e.name)) { seen.add(e.name); resources.push({ url: e.name, tag: e.initiatorType || 'resource' }); }
      }
      for (const node of [...document.querySelectorAll('img[src],link[href],video[src],audio[src],source[src]')].slice(0, 300)) {
        const raw = node.getAttribute('src') || node.getAttribute('href') || '';
        const u = abs(raw);
        if (u && /^https?:\/\//i.test(u) && !seen.has(u)) { seen.add(u); resources.push({ url: u, tag: node.tagName.toLowerCase() }); }
      }
    } catch { /* ignore */ }
    const iframes = [];
    try {
      for (const fr of [...document.querySelectorAll('iframe[src]')].slice(0, 60)) {
        const u = abs(fr.getAttribute('src'));
        if (u && /^https?:\/\//i.test(u)) iframes.push(u);
      }
    } catch { /* ignore */ }
    let inlineEventHandlers = 0;
    try { inlineEventHandlers = document.querySelectorAll('[onclick],[onerror],[onload],[onmouseover],[onfocus]').length; } catch { /* ignore */ }
    let targetBlankUnsafe = 0;
    try {
      targetBlankUnsafe = [...document.querySelectorAll('a[target="_blank"]')].filter((a) => !/noopener|noreferrer/i.test(a.getAttribute('rel') || '')).length;
    } catch { /* ignore */ }
    let metaCsp = '';
    try {
      const m = document.querySelector('meta[http-equiv="Content-Security-Policy"],meta[http-equiv="content-security-policy"]');
      if (m) metaCsp = m.getAttribute('content') || '';
    } catch { /* ignore */ }
    return {
      ok: true, url: location.href, headers: headers,
      dom: { links, forms, scripts, inlineScripts, resources, iframes, inlineEventHandlers, targetBlankUnsafe, metaCsp },
    };
  }

  function agentAct(msg) {
    const op = String(msg.op || '');
    if (op === 'audit_page') return agentAuditPage();
    if (op === 'context') return agentContext();
    if (op === 'summary') return buildRead();
    if (op === 'snapshot') return agentSnapshot(msg.limit);
    if (op === 'storage') return agentStorage();
    if (op === 'script_urls') {
      const scripts = [...document.scripts].map((s) => ({ src: s.src || '', inline: !s.src, bytes: (s.textContent || '').length })).filter((x) => x.src || x.bytes);
      return { ok: true, url: location.href, scripts: scripts.slice(0, 80) };
    }
    if (op === 'scroll') return agentScroll(msg);
    if (op === 'drag') return agentDrag(msg);
    if (op === 'focus') { const el = agentResolve(msg); if (!el) return { ok: false, error: 'element not found' }; try { el.focus(); } catch { /* ignore */ } return { ok: true, op: 'focus' }; }
    const el = agentResolve(msg);
    try {
      if (op === 'text') {
        if (msg.id === undefined && !msg.selector && !msg.text) return { ok: true, text: String((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').trim().slice(0, 4000) };
        if (!el) return { ok: false, error: 'element not found' };
        return { ok: true, op: 'text', text: String(el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim().slice(0, 4000) };
      }
      if (op === 'click') {
        if (!el) return { ok: false, error: 'element not found' };
        const lbl = elementLabel(el);
        if (DESTRUCTIVE_CLICK_RE.test(lbl)) return { ok: false, error: 'Refused destructive/financial click ("' + lbl.slice(0, 60) + '") -- requires explicit human action' };
        try { el.scrollIntoView({ block: 'center' }); } catch { /* ignore */ }
        el.click();
        const ui = agentSnapshot(120);
        return { ok: true, op: 'click', label: lbl.slice(0, 120), ui };
      }
      if (op === 'type') {
        if (!el) return { ok: false, error: 'element not found' };
        try { el.focus(); } catch { /* ignore */ }
        if (el.isContentEditable) {
          const val = String(msg.text == null ? '' : msg.text);
          if (msg.replace !== false) el.textContent = val; else el.textContent = String(el.textContent || '') + val;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          return { ok: true, op: 'type', tag: 'contenteditable' };
        }
        const nextVal = msg.replace === false ? String(el.value || '') + String(msg.text == null ? '' : msg.text) : String(msg.text == null ? '' : msg.text);
        setInputValue(el, nextVal);
        return { ok: true, op: 'type', tag: el.tagName.toLowerCase(), type: el.type || '', chars: nextVal.length };
      }
      if (op === 'select') {
        if (!el) return { ok: false, error: 'element not found' };
        el.value = String(msg.value == null ? '' : msg.value);
        el.dispatchEvent(new Event('change', { bubbles: true }));
        return { ok: true, op: 'select', value: el.value };
      }
      if (op === 'hover') {
        if (!el) return { ok: false, error: 'element not found' };
        try { el.scrollIntoView({ block: 'center' }); } catch { /* ignore */ }
        const r = el.getBoundingClientRect();
        const x = r.left + r.width / 2; const y = r.top + r.height / 2;
        for (const type of ['mouseover', 'mouseenter', 'mousemove']) {
          try { el.dispatchEvent(new MouseEvent(type, { bubbles: type !== 'mouseenter', clientX: x, clientY: y })); } catch { /* ignore */ }
        }
        return { ok: true, op: 'hover', label: agentName(el).slice(0, 80) };
      }
      if (op === 'right_click') {
        if (!el) return { ok: false, error: 'element not found' };
        const r = el.getBoundingClientRect();
        el.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, button: 2, clientX: r.left + r.width / 2, clientY: r.top + r.height / 2 }));
        return { ok: true, op: 'right_click', label: agentName(el).slice(0, 80) };
      }
      if (op === 'wait_for') {
        const selector = msg.selector ? String(msg.selector) : '';
        const text = msg.text ? String(msg.text) : '';
        const timeoutMs = Math.min(Math.max(Number(msg.timeoutMs) || 8000, 200), 30000);
        return new Promise((resolve) => {
          const started = Date.now();
          const found = () => {
            try { if (selector && document.querySelector(selector)) return true; } catch { /* ignore */ }
            if (text && String((document.body && document.body.innerText) || '').includes(text)) return true;
            return false;
          };
          const tick = () => {
            if (found()) { resolve({ ok: true, op: 'wait_for', found: true, waitedMs: Date.now() - started }); return; }
            if (Date.now() - started >= timeoutMs) { resolve({ ok: false, op: 'wait_for', error: 'timeout waiting for ' + (selector || text), waitedMs: Date.now() - started }); return; }
            setTimeout(tick, 150);
          };
          tick();
        });
      }
      return { ok: false, error: 'unknown agent op ' + op };
    } catch (e) {
      return { ok: false, error: String((e && e.message) || e) };
    }
  }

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
    if (msg.type === 'oub-agent') {
      let r;
      try { r = agentAct(msg); } catch (e) { r = { ok: false, error: String((e && e.message) || e) }; }
      if (r && typeof r.then === 'function') { r.then((x) => sendResponse(x), (e) => sendResponse({ ok: false, error: String(e) })); return true; }
      sendResponse(r);
      return false;
    }
    if (msg.type === 'oub-mail') { sendResponse(extractMail()); return false; }
    if (msg.type === 'oub-hud') { if (msg.show === false) hideHud(); else showHud(msg.text || 'active', msg.ms); sendResponse({ ok: true }); return false; }
    if (msg.type === 'oub-snapshot') { sendResponse(buildSnapshot()); return false; }
    if (msg.type === 'oub-read') { sendResponse(buildRead()); return false; }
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
