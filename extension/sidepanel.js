'use strict';
// sidepanel.js -- oub Cookie v2.0.0 UI controller.
// Safe DOM rendering only -- strictly createElement + textContent. Pure ASCII.
(() => {
  const $ = (id) => document.getElementById(id);
  const feed = $('feed');
  const out = $('out');
  const statusBar = $('statusBar');
  const scopePill = $('scopePill');
  const stopBtn = $('stopBtn');
  let paused = false;

  const AI_PRESETS = {
    ollama: { baseUrl: 'http://127.0.0.1:11434/v1', model: 'qwen2.5-coder:7b' },
    openrouter: { baseUrl: 'https://openrouter.ai/api/v1', model: 'deepseek/deepseek-chat' },
    deepseek: { baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
    openai: { baseUrl: 'https://api.openai.com/v1', model: 'gpt-4.1-mini' },
    groq: { baseUrl: 'https://api.groq.com/openai/v1', model: 'llama-3.3-70b-versatile' },
  };

  function send(msg) {
    return new Promise((resolve) => {
      try { chrome.runtime.sendMessage(msg, (r) => resolve(r)); } catch { resolve(null); }
    });
  }

  function setStatus(text) {
    statusBar.textContent = String(text || '');
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeTag(text, cls) {
    const s = document.createElement('span');
    s.className = 'tag' + (cls ? ' ' + cls : '');
    s.textContent = String(text || '');
    return s;
  }

  function addFeedRow(text, ok, at) {
    const row = document.createElement('div');
    row.className = 'row-item ' + (ok ? 'ok' : 'fail');
    const ic = document.createElement('span');
    ic.className = 'ic';
    ic.textContent = ok ? '[ok]' : '[x]';
    const tx = document.createElement('span');
    tx.className = 'tx';
    const tm = document.createElement('span');
    tm.className = 'tm';
    tm.textContent = at ? new Date(at).toLocaleTimeString() : '';
    tx.appendChild(tm);
    tx.appendChild(document.createTextNode(String(text || '')));
    row.appendChild(ic);
    row.appendChild(tx);
    feed.appendChild(row);
    while (feed.children.length > 180) feed.removeChild(feed.firstChild);
    feed.scrollTop = feed.scrollHeight;
  }

  function showOutput(data) {
    if (data == null) { out.textContent = '(no response)'; return; }
    if (typeof data === 'string') { out.textContent = data; return; }
    if (data.reply) { out.textContent = data.reply; return; }
    if (data.items && Array.isArray(data.items)) {
      const lines = [String(data.count | 0) + ' element(s) on ' + (data.url || '')];
      for (const it of data.items.slice(0, 60)) {
        lines.push(it.id + ' [' + it.tag + (it.type ? ':' + it.type : '') + '] ' + (it.text || it.name || it.href || ''));
      }
      out.textContent = lines.join('\n');
      return;
    }
    if (typeof data.dataUrl === 'string' && data.dataUrl.indexOf('data:image') === 0) {
      const img = $('shotPreview');
      if (img) { img.src = data.dataUrl; img.classList.add('show'); }
      out.textContent = 'Screenshot captured (' + data.dataUrl.length + ' chars)' + (data.annotated ? ' | SoM ' + (data.marks | 0) + ' marks' : '');
      return;
    }
    const img = $('shotPreview');
    if (img) {
      if (data && typeof data.screenshot === 'string' && data.screenshot.indexOf('data:image') === 0) {
        img.src = data.screenshot;
        img.classList.add('show');
      } else {
        img.classList.remove('show');
      }
    }
    out.textContent = JSON.stringify(data, null, 2).slice(0, 12000);
  }

  let inspSub = 'net';
  let liveNet = [];
  let liveCon = [];
  let liveSrc = [];
  let pendingConfirms = [];
  let activeConfirmId = null;
  let expandedConfirmId = null;
  let pendingApprovals = [];
  let activeApprovalId = null;

  function setSyncStatus(text, isErr) {
    const el = $('mcpSyncStatus');
    if (!el) return;
    el.textContent = String(text || '');
    el.className = isErr ? 'muted sync-err' : 'muted';
  }

  function formatRequestPreview(rp) {
    const lines = [];
    const m = String(rp.method || 'GET').toUpperCase();
    const em = String(rp.effectiveMethod || m).toUpperCase();
    let head = m;
    if (rp.methodOverride || em !== m) head += ' -> ' + em + ' [METHOD OVERRIDE]';
    if (rp.sessionSlot) head += ' [' + String(rp.sessionSlot) + ']';
    if (rp.destructiveGet) head += ' [DESTRUCTIVE GET]';
    lines.push(head);
    lines.push('URL: ' + String(rp.url || ''));
    if (rp.reason) lines.push('Reason: ' + String(rp.reason));
    if (Array.isArray(rp.proxyHeaders) && rp.proxyHeaders.length) {
      lines.push('Proxy Headers: ' + rp.proxyHeaders.join(', '));
    }
    const hdrs = Array.isArray(rp.headers) ? rp.headers : [];
    lines.push('--- Headers (' + hdrs.length + ') ---');
    if (!hdrs.length) {
      lines.push('(none)');
    } else {
      for (const h of hdrs) {
        if (!h || !h.name) continue;
        if (h.redacted) {
          const olen = Number.isFinite(Number(h.originalLength)) ? Number(h.originalLength) : 0;
          lines.push(String(h.name) + ': [REDACTED len=' + olen + ']');
        } else {
          lines.push(String(h.name) + ': ' + String(h.value == null ? '' : h.value));
        }
      }
    }
    const body = typeof rp.body === 'string' ? rp.body : '';
    const bLen = Number.isFinite(Number(rp.bodyLength)) ? Number(rp.bodyLength) : body.length;
    lines.push('--- Body (' + bLen + ' bytes' + (rp.bodyTruncated ? ', truncated' : '') + ') ---');
    lines.push(body || '(empty)');
    return lines.join('\n');
  }

  function renderConfirms() {
    const bar = $('confirmBar');
    if (!bar) return;
    const yesBtn = $('confirmYes');
    const warnEl = $('confirmWarn');
    const previewEl = $('confirmPreview');
    const expandBtn = $('confirmExpand');
    const next = pendingConfirms.length ? pendingConfirms[0] : null;
    if (!next) {
      activeConfirmId = null;
      expandedConfirmId = null;
      bar.classList.remove('show');
      if (yesBtn) yesBtn.disabled = false;
      if (warnEl) { warnEl.textContent = ''; warnEl.classList.add('confirm-hidden'); }
      if (previewEl) { previewEl.textContent = ''; previewEl.classList.add('confirm-hidden'); }
      if (expandBtn) expandBtn.classList.add('confirm-hidden');
      return;
    }
    if (activeConfirmId !== next.id) {
      activeConfirmId = next.id;
      if (expandedConfirmId !== next.id) expandedConfirmId = null;
    }
    $('confirmText').textContent = '[MCP CONFIRM] ' + next.op + ': ' + next.summary;
    const rp = next.requestPreview && typeof next.requestPreview === 'object' ? next.requestPreview : null;
    if (rp && previewEl) {
      const fullText = formatRequestPreview(rp);
      const allLines = fullText.split('\n');
      const needsExpand = fullText.length > 2000 || allLines.length > 30;
      const isExpanded = expandedConfirmId === next.id;
      previewEl.classList.remove('confirm-hidden');
      if (needsExpand && !isExpanded) {
        const collapsed = allLines.slice(0, 30).join('\n').slice(0, 2000);
        previewEl.textContent = collapsed;
        if (warnEl) {
          warnEl.textContent = 'Showing first ' + collapsed.length + ' of ' + fullText.length + ' chars -- click \'Show Full Request\' before approving';
          warnEl.classList.remove('confirm-hidden');
        }
        if (expandBtn) expandBtn.classList.remove('confirm-hidden');
        if (yesBtn) yesBtn.disabled = true;
      } else {
        previewEl.textContent = fullText;
        if (warnEl) { warnEl.textContent = ''; warnEl.classList.add('confirm-hidden'); }
        if (expandBtn) expandBtn.classList.add('confirm-hidden');
        if (yesBtn) yesBtn.disabled = false;
      }
    } else {
      if (warnEl) { warnEl.textContent = ''; warnEl.classList.add('confirm-hidden'); }
      if (previewEl) { previewEl.textContent = ''; previewEl.classList.add('confirm-hidden'); }
      if (expandBtn) expandBtn.classList.add('confirm-hidden');
      if (yesBtn) yesBtn.disabled = false;
    }
    bar.classList.add('show');
  }

  function formatApprovalDiff(a) {
    const lines = [];
    lines.push('Action: ' + String(a.action || a.kind || a.op || 'policy-change'));
    if (a.reason) lines.push('Reason: ' + String(a.reason));
    const prev = a.prev && typeof a.prev === 'object' ? a.prev : {};
    const next = a.next && typeof a.next === 'object' ? a.next : {};
    if (prev.activeTarget !== undefined || next.activeTarget !== undefined || prev.target !== undefined || next.target !== undefined) {
      const pt = prev.activeTarget !== undefined ? prev.activeTarget : (prev.target || '');
      const nt = next.activeTarget !== undefined ? next.activeTarget : (next.target || '');
      lines.push('target: ' + String(pt || '(none)') + ' -> ' + String(nt || pt || '(none)'));
    }
    if (Array.isArray(prev.scopeHosts) || Array.isArray(next.scopeHosts)) {
      lines.push('scope (old): ' + ((prev.scopeHosts || []).join(', ') || '(empty)'));
      lines.push('scope (new): ' + ((next.scopeHosts || []).join(', ') || '(unchanged)'));
    }
    if (typeof prev.freeBrowse === 'boolean' || typeof next.freeBrowse === 'boolean') {
      lines.push('freeBrowse: ' + String(Boolean(prev.freeBrowse)) + ' -> ' + String(typeof next.freeBrowse === 'boolean' ? next.freeBrowse : Boolean(prev.freeBrowse)));
    }
    if (typeof prev.paused === 'boolean' || typeof next.paused === 'boolean') {
      lines.push('paused: ' + String(Boolean(prev.paused)) + ' -> ' + String(typeof next.paused === 'boolean' ? next.paused : Boolean(prev.paused)));
    }
    if (a.expiresAt) {
      const secs = Math.max(0, Math.round((Number(a.expiresAt) - Date.now()) / 1000));
      lines.push('expires in: ' + secs + 's (single-use)');
    }
    return lines.join('\n');
  }

  function renderApprovals() {
    const card = $('approvalCard');
    if (!card) return;
    const now = Date.now();
    pendingApprovals = (Array.isArray(pendingApprovals) ? pendingApprovals : []).filter((a) => a && a.id && (!a.expiresAt || Number(a.expiresAt) > now));
    const next = pendingApprovals.length ? pendingApprovals[0] : null;
    if (!next) { activeApprovalId = null; card.classList.remove('show'); return; }
    activeApprovalId = next.id;
    $('approvalText').textContent = formatApprovalDiff(next);
    card.classList.add('show');
  }

  function renderInspect() {
    const box = $('inspList');
    if (!box) return;
    clearNode(box);
    const q = ($('inspFilter') ? $('inspFilter').value : '').trim().toLowerCase();
    if (inspSub === 'net' || inspSub === 'lin') {
      const rows = liveNet.filter((e) => !q || (e.method + ' ' + e.host + ' ' + e.path + ' ' + e.status + ' ' + (e.lineage || []).join(' ')).toLowerCase().includes(q));
      if (!rows.length) { const m = document.createElement('div'); m.className = 'muted'; m.textContent = 'No in-scope requests recorded yet.'; box.appendChild(m); return; }
      for (const e of rows.slice(0, 50)) {
        const card = document.createElement('div');
        card.className = 'acct-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        top.appendChild(makeTag(e.method + ' ' + (e.status || '-'), e.status >= 400 ? 'bad' : 'ok'));
        const pEl = document.createElement('span');
        pEl.className = 'muted';
        pEl.textContent = (e.graphqlOp ? '[GQL ' + e.graphqlOp + '] ' : '') + (e.path || '/');
        top.appendChild(pEl);
        card.appendChild(top);
        const sub = document.createElement('div');
        sub.className = 'muted';
        sub.textContent = inspSub === 'lin'
          ? ((e.lineage && e.lineage.length) ? e.lineage.join('\n') : '(no JS call frames)')
          : (e.host + ' | req: ' + ((e.bodyKeys || []).join(',') || '-') + ' | resp: ' + ((e.respKeys || []).join(',') || '-'));
        card.appendChild(sub);
        box.appendChild(card);
      }
      return;
    }
    if (inspSub === 'con') {
      const rows = liveCon.filter((e) => !q || (e.level + ' ' + e.text + ' ' + e.source).toLowerCase().includes(q));
      if (!rows.length) { const m = document.createElement('div'); m.className = 'muted'; m.textContent = 'No console logs captured yet.'; box.appendChild(m); return; }
      for (const e of rows.slice(0, 50)) {
        const card = document.createElement('div');
        card.className = 'acct-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        top.appendChild(makeTag(e.level || 'log', e.level === 'error' || e.level === 'exception' ? 'bad' : (e.level === 'warn' ? 'warn' : '')));
        const tEl = document.createElement('span');
        tEl.textContent = e.text || '';
        top.appendChild(tEl);
        card.appendChild(top);
        box.appendChild(card);
      }
      return;
    }
    if (inspSub === 'src') {
      const rows = liveSrc.filter((s) => !q || (s.url + ' ' + s.kind).toLowerCase().includes(q));
      if (!rows.length) { const m = document.createElement('div'); m.className = 'muted'; m.textContent = 'Click Sync to list loaded JS/Wasm resources.'; box.appendChild(m); return; }
      for (const s of rows.slice(0, 80)) {
        const card = document.createElement('div');
        card.className = 'acct-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        top.appendChild(makeTag(s.kind || 'js', s.kind === 'wasm' ? 'warn' : 'acc'));
        const uEl = document.createElement('span');
        uEl.className = 'muted';
        uEl.textContent = s.url || '';
        top.appendChild(uEl);
        card.appendChild(top);
        box.appendChild(card);
      }
    }
  }

  // Tab switching
  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      for (const b of document.querySelectorAll('.tab')) b.classList.toggle('active', b === btn);
      for (const p of document.querySelectorAll('.panel')) p.classList.toggle('active', p.id === 'tab-' + tab);
      if (tab === 'audit') refreshAudit();
      if (tab === 'vault') refreshStatus();
      if (tab === 'inspect') { renderInspect(); if (inspSub === 'src' && !liveSrc.length) send({ type: 'oub-local-drive', op: 'sources' }).then((r) => { if (r && Array.isArray(r.sources)) { liveSrc = r.sources; renderInspect(); } }); }
    });
  }

  function setPausedUi(p) {
    paused = !!p;
    stopBtn.textContent = paused ? 'RESUME' : 'STOP';
    stopBtn.classList.toggle('paused', paused);
  }

  function renderScopeChips(hosts) {
    const wrap = $('scopeChips');
    clearNode(wrap);
    if (!hosts.length) {
      const m = document.createElement('span');
      m.className = 'muted';
      m.textContent = 'No domains added yet (fail-closed: everything blocked).';
      wrap.appendChild(m);
      return;
    }
    for (const h of hosts) {
      const chip = document.createElement('span');
      chip.className = 'chip';
      chip.appendChild(document.createTextNode(h));
      const x = document.createElement('button');
      x.type = 'button';
      x.textContent = 'x';
      x.title = 'Remove ' + h;
      x.addEventListener('click', async () => {
        const r = await send({ type: 'oub-scope-remove', entry: h });
        if (r && r.ok) { setStatus('Removed scope: ' + h); refreshStatus(); }
      });
      chip.appendChild(x);
      wrap.appendChild(chip);
    }
  }

  function renderVault(vault, activeAcct) {
    const wrap = $('vaultList');
    clearNode(wrap);
    for (const acct of ['A', 'B', 'C']) {
      const slot = vault && vault[acct];
      const saved = !!(slot && slot.saved);
      const a = (slot && slot.analysis) || {};

      const box = document.createElement('div');
      box.className = 'acct-row';

      const top = document.createElement('div');
      top.className = 'acct-top';
      const title = document.createElement('div');
      const strong = document.createElement('b');
      strong.textContent = 'Account ' + acct + (activeAcct === acct && saved ? ' (active)' : '');
      const sub = document.createElement('div');
      sub.className = 'muted';
      sub.textContent = saved ? (slot.host + ' -- saved ' + new Date(slot.capturedAt).toLocaleTimeString()) : 'Empty -- log in on in-scope tab and click Save';
      title.appendChild(strong);
      title.appendChild(sub);

      const acts = document.createElement('div');
      acts.className = 'ctrls';

      const saveBtn = document.createElement('button');
      saveBtn.className = 'btn primary';
      saveBtn.type = 'button';
      saveBtn.textContent = 'Save';
      saveBtn.addEventListener('click', async () => {
        const r = await send({ type: 'oub-vault-save', account: acct });
        setStatus(r && r.ok ? 'Saved Account ' + acct + ' (' + r.host + ')' : (r && r.error) || 'Save failed');
        refreshStatus();
      });

      const swBtn = document.createElement('button');
      swBtn.className = 'btn';
      swBtn.type = 'button';
      swBtn.textContent = 'Switch';
      swBtn.disabled = !saved;
      swBtn.addEventListener('click', async () => {
        const r = await send({ type: 'oub-vault-switch', account: acct });
        setStatus(r && r.ok ? 'Switched to Account ' + acct : (r && r.error) || 'Switch failed');
        refreshStatus();
      });

      const curlBtn = document.createElement('button');
      curlBtn.className = 'btn';
      curlBtn.type = 'button';
      curlBtn.textContent = 'cURL';
      curlBtn.disabled = !saved;
      curlBtn.addEventListener('click', async () => {
        const r = await send({ type: 'oub-vault-export-curl', account: acct });
        if (r && r.ok && r.curl) {
          try { await navigator.clipboard.writeText(r.curl); setStatus('Copied Account ' + acct + ' cURL to clipboard'); }
          catch { setStatus('Clipboard blocked'); }
        }
      });

      acts.appendChild(saveBtn);
      acts.appendChild(swBtn);
      acts.appendChild(curlBtn);
      top.appendChild(title);
      top.appendChild(acts);
      box.appendChild(top);

      if (saved) {
        const tags = document.createElement('div');
        tags.className = 'tags';
        tags.appendChild(makeTag((a.cookieCount || 0) + 'c', 'acc'));
        tags.appendChild(makeTag((a.storageKeys || 0) + 'st'));
        if (a.jwtAlg) tags.appendChild(makeTag(a.jwtAlg, a.jwtAlg.toLowerCase() === 'none' ? 'bad' : ''));
        if (typeof a.expiresInMin === 'number') {
          tags.appendChild(makeTag(a.expiresInMin <= 0 ? 'EXPIRED' : 'exp:' + a.expiresInMin + 'm', a.expiresInMin <= 0 ? 'bad' : a.expiresInMin < 15 ? 'warn' : 'ok'));
        }
        if (a.xssAtoRisk === 'HIGH') tags.appendChild(makeTag('XSS->ATO', 'warn'));
        if (a.crossSiteCsrfRisk) tags.appendChild(makeTag('SameSite=None', 'warn'));
        if (a.cookieTossingNames && a.cookieTossingNames.length) tags.appendChild(makeTag('toss:' + a.cookieTossingNames.length, 'warn'));
        box.appendChild(tags);
      }
      wrap.appendChild(box);
    }
  }

  let aiLoadedOnce = false;
  async function refreshStatus() {
    const r = await send({ type: 'oub-status' });
    if (!r || !r.ok) return;
    setPausedUi(r.paused);
    if (r.inScope) {
      scopePill.textContent = 'IN: ' + r.tabHost;
      scopePill.className = 'pill in';
    } else if (r.protectedHost) {
      scopePill.textContent = 'PROTECTED';
      scopePill.className = 'pill out';
    } else {
      scopePill.textContent = r.tabHost ? 'OUT: ' + r.tabHost : 'NO TAB';
      scopePill.className = 'pill out';
    }
    renderScopeChips(r.scopeHosts || []);
    renderVault(r.vault || {}, r.activeAccount);
    if (Array.isArray(r.network)) liveNet = r.network;
    if (Array.isArray(r.console)) liveCon = r.console;
    if (Array.isArray(r.pendingConfirms)) { pendingConfirms = r.pendingConfirms; renderConfirms(); }
    if (Array.isArray(r.pendingApprovals)) { pendingApprovals = r.pendingApprovals; renderApprovals(); }
    if (r.mcp) {
      const wp = $('wsPill');
      if (wp) {
        wp.textContent = r.mcp.ws ? (r.mcp.latencyMs != null ? 'WS ' + r.mcp.latencyMs + 'ms' : 'WS LIVE') : (r.mcp.enabled ? 'WS WAIT' : 'MCP OFF');
        wp.className = 'pill' + (r.mcp.ws ? ' ws-on' : '');
      }
      for (const b of document.querySelectorAll('#mcpModeGrid .mode-btn')) {
        b.classList.toggle('active', b.dataset.mode === (r.mcp.mode || 'balanced'));
      }
      if ($('mcpAllowEval')) $('mcpAllowEval').checked = !!r.mcp.allowEval;
      if ($('mcpPolicyToken') && r.mcp.hasPolicyToken) $('mcpPolicyToken').placeholder = '(policy token saved locally)';
      if (!aiLoadedOnce) {
        if ($('mcpEnabled')) $('mcpEnabled').checked = !!r.mcp.enabled;
        if ($('mcpUrl')) $('mcpUrl').value = r.mcp.url || 'http://127.0.0.1:7788';
        if ($('mcpAllowContent')) $('mcpAllowContent').checked = !!r.mcp.allowContent;
        if ($('mcpToken') && r.mcp.hasToken) $('mcpToken').placeholder = '(ext token saved locally)';
      }
    }
    if (!aiLoadedOnce && r.ai) {
      aiLoadedOnce = true;
      $('aiPreset').value = r.ai.preset || 'ollama';
      $('aiBaseUrl').value = r.ai.baseUrl || '';
      $('aiModel').value = r.ai.model || '';
      $('aiAllowJs').checked = !!r.ai.allowAiJs;
      $('aiPersona').value = r.ai.persona || '';
      if (r.ai.hasKey) $('aiKey').placeholder = '(saved locally -- leave blank to keep existing key)';
    }
  }

  async function refreshAudit() {
    // JWTs
    const jr = await send({ type: 'oub-inspect-jwt' });
    const jwtWrap = $('jwtList');
    clearNode(jwtWrap);
    const jwts = (jr && Array.isArray(jr.jwts)) ? jr.jwts : [];
    if (!jwts.length) {
      const m = document.createElement('div');
      m.className = 'muted';
      m.textContent = jr && jr.blocked ? 'Scope Guard: active tab is out-of-scope or protected.' : 'No JWT detected on active in-scope tab.';
      jwtWrap.appendChild(m);
    } else {
      for (const j of jwts) {
        const box = document.createElement('div');
        box.className = 'acct-row';
        const hdr = document.createElement('b');
        hdr.textContent = j.source + ' [' + (j.alg || '?') + ']';
        const pre = document.createElement('pre');
        pre.textContent = JSON.stringify({ claims: j.claims, warnings: j.warnings }, null, 2);
        box.appendChild(hdr);
        box.appendChild(pre);
        jwtWrap.appendChild(box);
      }
    }

    // Live cookies
    const cr = await send({ type: 'oub-list-cookies' });
    const cWrap = $('cookieList');
    clearNode(cWrap);
    const cookies = (cr && Array.isArray(cr.cookies)) ? cr.cookies : [];
    if (!cookies.length) {
      const m = document.createElement('div');
      m.className = 'muted';
      m.textContent = cr && cr.blocked ? 'Scope Guard: active tab is out-of-scope or protected.' : 'No cookies on active in-scope tab.';
      cWrap.appendChild(m);
    } else {
      for (const c of cookies.slice(0, 30)) {
        const box = document.createElement('div');
        box.className = 'acct-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        const nameEl = document.createElement('b');
        nameEl.textContent = c.name;
        const tags = document.createElement('div');
        tags.className = 'tags';
        tags.appendChild(makeTag(c.httpOnly ? 'HttpOnly' : 'JS-READ', c.httpOnly ? 'ok' : 'warn'));
        tags.appendChild(makeTag(c.secure ? 'Secure' : 'NoSecure', c.secure ? 'ok' : 'warn'));
        if (c.sameSite) tags.appendChild(makeTag(String(c.sameSite)));
        top.appendChild(nameEl);
        top.appendChild(tags);

        const editRow = document.createElement('div');
        editRow.className = 'inline-row';
        const valIn = document.createElement('input');
        valIn.value = c.value || '';
        const setBtn = document.createElement('button');
        setBtn.className = 'btn';
        setBtn.type = 'button';
        setBtn.textContent = 'Set';
        setBtn.addEventListener('click', async () => {
          const r = await send({ type: 'oub-edit-cookie', name: c.name, value: valIn.value, path: c.path, secure: c.secure, httpOnly: c.httpOnly });
          setStatus(r && r.ok ? 'Updated cookie ' + c.name : (r && r.error) || 'Update failed');
        });
        const delBtn = document.createElement('button');
        delBtn.className = 'btn danger';
        delBtn.type = 'button';
        delBtn.textContent = 'Del';
        delBtn.addEventListener('click', async () => {
          const r = await send({ type: 'oub-edit-cookie', name: c.name, remove: true });
          setStatus(r && r.ok ? 'Removed cookie ' + c.name : (r && r.error) || 'Remove failed');
          refreshAudit();
        });
        editRow.appendChild(valIn);
        editRow.appendChild(setBtn);
        editRow.appendChild(delBtn);

        box.appendChild(top);
        box.appendChild(editRow);
        cWrap.appendChild(box);
      }
    }

    // Passive findings
    const fr = await send({ type: 'oub-findings' });
    const fWrap = $('findingsList');
    clearNode(fWrap);
    const list = (fr && Array.isArray(fr.findings)) ? fr.findings : [];
    if (!list.length) {
      const m = document.createElement('div');
      m.className = 'muted';
      m.textContent = 'No passive findings logged yet.';
      fWrap.appendChild(m);
    } else {
      for (const f of list.slice().reverse().slice(0, 30)) {
        const box = document.createElement('div');
        box.className = 'acct-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        const sevCls = f.severity === 'critical' || f.severity === 'high' ? 'bad' : f.severity === 'medium' ? 'warn' : 'acc';
        top.appendChild(makeTag(String(f.severity || 'info').toUpperCase() + ' | ' + f.kind, sevCls));
        const hostEl = document.createElement('span');
        hostEl.className = 'muted';
        hostEl.textContent = (f.host || '') + (f.path || '');
        top.appendChild(hostEl);
        const det = document.createElement('div');
        det.textContent = (f.cookieName ? '[' + f.cookieName + '] ' : '') + (f.detail || '');
        box.appendChild(top);
        box.appendChild(det);
        fWrap.appendChild(box);
      }
    }
  }

  // Controls
  $('btn-snapshot').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'observe' })); });
  if ($('btn-som')) $('btn-som').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'screenshot', format: 'jpeg', quality: 82, annotate: true })); });
  $('btn-read').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'read' })); });
  $('btn-shot').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'screenshot', format: 'jpeg', quality: 82 })); });
  $('btn-hud').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'hud', show: true, text: 'active', ms: 3000 })); });
  $('btn-clear-feed').addEventListener('click', () => { clearNode(feed); out.textContent = 'Ready.'; if ($('shotPreview')) $('shotPreview').classList.remove('show'); });

  // HITL confirmation buttons
  if ($('confirmExpand')) $('confirmExpand').addEventListener('click', () => {
    if (!activeConfirmId) return;
    expandedConfirmId = activeConfirmId;
    renderConfirms();
  });
  if ($('confirmYes')) $('confirmYes').addEventListener('click', async () => {
    if (!activeConfirmId || $('confirmYes').disabled) return;
    const id = activeConfirmId;
    pendingConfirms = pendingConfirms.filter((c) => c.id !== id);
    await send({ type: 'oub-confirm-reply', id, allow: true });
    renderConfirms();
  });
  if ($('confirmNo')) $('confirmNo').addEventListener('click', async () => {
    if (!activeConfirmId) return;
    const id = activeConfirmId;
    pendingConfirms = pendingConfirms.filter((c) => c.id !== id);
    await send({ type: 'oub-confirm-reply', id, allow: false });
    renderConfirms();
  });

  // Human policy approval buttons (scope expansion, target switch, freeBrowse, resume)
  if ($('approvalYes')) $('approvalYes').addEventListener('click', async () => {
    if (!activeApprovalId) return;
    const id = activeApprovalId;
    const r = await send({ type: 'oub-approval-reply', id, allow: true });
    if (r && Array.isArray(r.pendingApprovals)) pendingApprovals = r.pendingApprovals;
    else pendingApprovals = pendingApprovals.filter((a) => a.id !== id);
    renderApprovals();
    if (r && r.ok) { setSyncStatus('Approval applied', false); setStatus('Human approval accepted'); }
    else { setSyncStatus((r && r.error) || 'Approval sync failed', true); setStatus((r && r.error) || 'Approval sync failed'); }
    refreshStatus();
  });
  if ($('approvalNo')) $('approvalNo').addEventListener('click', async () => {
    if (!activeApprovalId) return;
    const id = activeApprovalId;
    const r = await send({ type: 'oub-approval-reply', id, allow: false });
    if (r && Array.isArray(r.pendingApprovals)) pendingApprovals = r.pendingApprovals;
    else pendingApprovals = pendingApprovals.filter((a) => a.id !== id);
    renderApprovals();
    if (r && r.ok) { setSyncStatus('Approval rejected', false); setStatus('Human approval rejected'); }
    else { setSyncStatus((r && r.error) || 'Reject sync failed', true); setStatus((r && r.error) || 'Reject sync failed'); }
    refreshStatus();
  });

  // Inspect sub-tabs
  for (const s of document.querySelectorAll('#inspSegs .seg')) {
    s.addEventListener('click', () => {
      inspSub = s.dataset.sub;
      for (const x of document.querySelectorAll('#inspSegs .seg')) x.classList.toggle('active', x === s);
      if (inspSub === 'src') {
        send({ type: 'oub-local-drive', op: 'sources' }).then((r) => { if (r && Array.isArray(r.sources)) liveSrc = r.sources; renderInspect(); });
      } else renderInspect();
    });
  }
  if ($('inspFilter')) $('inspFilter').addEventListener('input', renderInspect);
  if ($('btn-insp-sync')) $('btn-insp-sync').addEventListener('click', async () => {
    if (inspSub === 'src') { const r = await send({ type: 'oub-local-drive', op: 'sources' }); if (r && Array.isArray(r.sources)) liveSrc = r.sources; renderInspect(); }
    else { await refreshStatus(); renderInspect(); }
  });

  // MCP live mode & bridge controls
  for (const b of document.querySelectorAll('#mcpModeGrid .mode-btn')) {
    b.addEventListener('click', async () => {
      const r = await send({ type: 'oub-save-mcp', mode: b.dataset.mode, explicitMode: true });
      if (r && r.ok) {
        if (r.syncError) {
          setSyncStatus('Mode saved locally; sync failed: ' + r.syncError, true);
          setStatus('MCP mode -> ' + r.mode + ' (SYNC ERROR: ' + r.syncError + ')');
        } else {
          setSyncStatus(r.hubSynced ? 'Mode synced: ' + r.mode : 'Mode saved locally: ' + r.mode, false);
          setStatus('MCP mode -> ' + r.mode);
        }
        refreshStatus();
      } else {
        setSyncStatus((r && r.error) || 'Mode update failed', true);
      }
    });
  }
  if ($('mcpAllowEval')) $('mcpAllowEval').addEventListener('change', async () => {
    const enabled = $('mcpAllowEval').checked;
    const r = await send({ type: 'oub-save-mcp', allowEval: enabled });
    if (r && r.ok) {
      setStatus(enabled ? 'Eval enabled (every call still asks Approve)' : 'Eval disabled (default safe)');
      if (r.syncError) setSyncStatus('Eval local-only; bridge sync warning: ' + r.syncError, true);
    }
  });
  if ($('btn-save-mcp')) $('btn-save-mcp').addEventListener('click', async () => {
    const r = await send({
      type: 'oub-save-mcp',
      enabled: $('mcpEnabled').checked,
      url: $('mcpUrl').value.trim(),
      token: $('mcpToken').value.trim(),
      policyToken: $('mcpPolicyToken') ? $('mcpPolicyToken').value.trim() : '',
      allowContent: $('mcpAllowContent').checked,
      allowEval: $('mcpAllowEval') ? $('mcpAllowEval').checked : false,
    });
    if (r && r.ok) {
      $('mcpToken').value = '';
      if ($('mcpPolicyToken')) $('mcpPolicyToken').value = '';
      if (r.syncError) {
        setSyncStatus('Sync error: ' + r.syncError, true);
        setStatus('MCP saved locally (SYNC ERROR: ' + r.syncError + ')');
      } else {
        setSyncStatus(r.hubSynced ? 'Bridge & policy synced' : 'Saved locally', false);
        setStatus('MCP bridge updated');
      }
      refreshStatus();
    } else {
      setSyncStatus((r && r.error) || 'Invalid MCP settings', true);
      setStatus((r && r.error) || 'Invalid MCP settings');
    }
  });
  if ($('btn-copy-mcp')) $('btn-copy-mcp').addEventListener('click', async () => {
    const snippet = JSON.stringify({ mcp: { servers: { 'oub-browser': { type: 'local', command: ['node', '<path-to-cookie>/mcp/browser-mcp.js', '--standalone', '--permission', 'balanced'] } } } }, null, 2);
    try { await navigator.clipboard.writeText(snippet); setStatus('Copied OpenCode MCP config'); } catch { setStatus('Clipboard blocked'); }
  });

  stopBtn.addEventListener('click', async () => {
    const next = !paused;
    const r = await send({ type: 'oub-set-paused', paused: next });
    if (r && r.ok) {
      setPausedUi(r.paused);
      if (r.syncError) {
        setSyncStatus('STOP/resume sync failed: ' + r.syncError, true);
        addFeedRow((next ? 'STOP active locally' : 'Resumed locally') + ' -- sync error: ' + r.syncError, false, Date.now());
        setStatus('SYNC ERROR: ' + r.syncError);
      } else {
        setSyncStatus(r.hubSynced ? (next ? 'STOP synced' : 'Resume synced') : '', false);
        addFeedRow(next ? 'STOP activated -- all driving paused' : 'Resumed by human', true, Date.now());
        setStatus(next ? 'STOP active' : 'Ready');
      }
    } else {
      const err = (r && r.error) || 'STOP/resume failed';
      setSyncStatus(err, true);
      setStatus(err);
    }
  });

  $('btn-scope-add').addEventListener('click', async () => {
    const val = $('scopeInput').value.trim();
    if (!val) return;
    const r = await send({ type: 'oub-scope-add', entry: val });
    if (r && r.ok) { $('scopeInput').value = ''; setStatus('Added to scope: ' + r.entry); refreshStatus(); }
    else setStatus((r && r.error) || 'Scope add refused');
  });
  $('btn-scope-cur').addEventListener('click', async () => {
    const r = await send({ type: 'oub-scope-add-current' });
    if (r && r.ok) { setStatus('Added current tab to scope: ' + r.entry); refreshStatus(); }
    else setStatus((r && r.error) || 'Current tab blocked by Scope Guard');
  });
  $('btn-logout').addEventListener('click', async () => {
    const r = await send({ type: 'oub-vault-logout' });
    setStatus(r && r.ok ? 'Cleared ' + r.removed + ' cookies on ' + r.host : (r && r.error) || 'Logout failed');
  });
  $('btn-wipe').addEventListener('click', async () => {
    const r = await send({ type: 'oub-wipe-all' });
    if (r && r.ok) { setStatus('Wiped all local vault data & findings'); refreshStatus(); refreshAudit(); }
  });
  $('btn-refresh-audit').addEventListener('click', refreshAudit);

  // BYO-AI controls
  $('aiPreset').addEventListener('change', () => {
    const p = AI_PRESETS[$('aiPreset').value];
    if (p) { $('aiBaseUrl').value = p.baseUrl; $('aiModel').value = p.model; }
  });
  $('btn-save-ai').addEventListener('click', async () => {
    const keyVal = $('aiKey').value.trim();
    const payload = {
      type: 'oub-save-ai',
      preset: $('aiPreset').value,
      baseUrl: $('aiBaseUrl').value.trim(),
      model: $('aiModel').value.trim(),
      allowAiJs: $('aiAllowJs').checked,
      persona: $('aiPersona').value,
    };
    if (keyVal) payload.apiKey = keyVal;
    const r = await send(payload);
    if (r && r.ok) { $('aiKey').value = ''; $('aiKey').placeholder = '(saved locally)'; setStatus('AI settings saved locally'); }
    else setStatus((r && r.error) || 'Invalid AI settings');
  });

  // Bottom prompt composer
  async function submitPrompt() {
    const box = $('prompt');
    const text = box.value.trim();
    if (!text) return;
    box.value = '';
    addFeedRow('> ' + text, true, Date.now());
    setStatus('Running...');
    const r = await send({ type: 'oub-prompt', text });
    showOutput(r);
    setStatus(r && r.ok ? 'Done' : (r && r.error) || 'Failed');
  }
  $('btn-send').addEventListener('click', submitPrompt);
  $('prompt').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submitPrompt(); } });

  chrome.runtime.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'oub-activity-update' && msg.entry) addFeedRow(msg.entry.text, msg.entry.ok, msg.entry.at);
    if (msg.type === 'oub-net-update' && msg.entry) { liveNet.unshift(msg.entry); if (liveNet.length > 80) liveNet.pop(); renderInspect(); }
    if (msg.type === 'oub-console-update' && msg.entry) { liveCon.unshift(msg.entry); if (liveCon.length > 80) liveCon.pop(); renderInspect(); }
    if (msg.type === 'oub-confirm-request' && msg.confirm) { pendingConfirms.push(msg.confirm); renderConfirms(); }
    if (msg.type === 'oub-confirm-cleared' && msg.id) { pendingConfirms = pendingConfirms.filter((c) => c.id !== msg.id); renderConfirms(); }
    if (msg.type === 'oub-approval-update' && Array.isArray(msg.pendingApprovals)) { pendingApprovals = msg.pendingApprovals; renderApprovals(); }
    if (msg.type === 'oub-state-update') {
      if (typeof msg.paused === 'boolean') setPausedUi(msg.paused);
      if (Array.isArray(msg.pendingApprovals)) { pendingApprovals = msg.pendingApprovals; renderApprovals(); }
      if (msg.mcpPolicy && typeof msg.mcpPolicy === 'object') {
        for (const b of document.querySelectorAll('#mcpModeGrid .mode-btn')) {
          b.classList.toggle('active', b.dataset.mode === (msg.mcpPolicy.mode || 'balanced'));
        }
        if ($('mcpAllowEval') && typeof msg.mcpPolicy.allowEval === 'boolean') $('mcpAllowEval').checked = msg.mcpPolicy.allowEval;
      }
      if (msg.syncError) setSyncStatus('Sync error: ' + msg.syncError, true);
      else if (msg.hubSynced === true) setSyncStatus('Synced with bridge', false);
      if (typeof msg.ws === 'boolean') {
        const wp = $('wsPill');
        if (wp) {
          wp.textContent = msg.ws ? (msg.wsLatencyMs != null ? 'WS ' + msg.wsLatencyMs + 'ms' : 'WS LIVE') : 'WS WAIT';
          wp.className = 'pill' + (msg.ws ? ' ws-on' : '');
        }
      }
    }
    if (msg.type === 'oub-mcp-state') refreshStatus();
  });
  send({ type: 'oub-activity' }).then((r) => {
    if (r && Array.isArray(r.entries)) for (const e of r.entries.slice(-50)) addFeedRow(e.text, e.ok, e.at);
  });

  refreshStatus();
  setInterval(refreshStatus, 5000);
})();
