'use strict';
// sidepanel.js -- oub Cookie v2.0.0 UI controller.
// Safe DOM rendering only -- strictly createElement + textContent. Pure ASCII.
(() => {
  const $ = (id) => document.getElementById(id);
  const TK = window.OubToolkit;
  const PC = window.OubProbeChecklists;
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
      out.textContent = 'Screenshot captured (' + data.dataUrl.length + ' bytes)';
      return;
    }
    out.textContent = JSON.stringify(data, null, 2).slice(0, 12000);
  }

  // Tab switching
  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      for (const b of document.querySelectorAll('.tab')) b.classList.toggle('active', b === btn);
      for (const p of document.querySelectorAll('.panel')) p.classList.toggle('active', p.id === 'tab-' + tab);
      if (tab === 'audit') { refreshAudit(); refreshPassiveAudit(); refreshFindingsWorkbench(); }
      if (tab === 'vault') { refreshStatus(); refreshOobStatus(); }
      if (tab === 'repeater') refreshRepeaterIdentities();
      if (tab === 'net') refreshNetList();
      if (tab === 'ai') refreshAgentHistory();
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
  let agentLoadedOnce = false;
  let questionShown = '';

  function renderQuestion(q) {
    const card = $('agentQuestionCard');
    if (!q || !q.question) {
      if (questionShown) {
        questionShown = '';
        card.style.display = 'none';
        $('agentQuestionText').textContent = '';
        card.dataset.qid = '';
      }
      return;
    }
    if (questionShown !== q.id) {
      questionShown = q.id;
      card.dataset.qid = q.id;
      const txt = String(q.question || '') + (q.kind ? '\n\n[' + String(q.kind) + ']' : '');
      $('agentQuestionText').textContent = txt;
      card.style.display = 'flex';
      setStatus('Agent is waiting for your reply (AI tab)');
    }
  }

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
    if (r.vaultSecurity) refreshVaultSecurity(r.vaultSecurity);
    if (!aiLoadedOnce && r.ai) {
      aiLoadedOnce = true;
      $('aiPreset').value = r.ai.preset || 'ollama';
      $('aiBaseUrl').value = r.ai.baseUrl || '';
      $('aiModel').value = r.ai.model || '';
      $('aiAllowJs').checked = !!r.ai.allowAiJs;
      $('aiPersona').value = r.ai.persona || '';
      if (r.ai.hasKey) $('aiKey').placeholder = '(saved locally -- leave blank to keep existing key)';
    }
    if (r.agent) {
      if (!agentLoadedOnce) {
        agentLoadedOnce = true;
        $('agentEngine').value = r.agent.engine === 'opencode' ? 'opencode' : 'direct';
        $('agentBridgeUrl').value = r.agent.bridgeUrl || 'http://127.0.0.1:7332';
        $('agentAllowMutating').checked = !!r.agent.allowMutatingHttp;
        const oc = r.agent.opencode || {};
        $('agentOcProvider').value = oc.provider || 'opencode';
        $('agentOcModel').value = oc.model || 'opencode/deepseek-v4.1-flash-free';
        $('agentOcVariant').value = oc.variant || '';
        $('agentOcBaseUrl').value = oc.baseUrl || '';
        $('agentOcSession').value = oc.sessionKey || 'default';
        if (r.agent.bridgeConfigured) $('agentBridgeToken').placeholder = '(saved locally -- leave blank to keep existing token)';
        if (oc.hasKey) $('agentOcKey').placeholder = '(saved locally -- leave blank to keep existing key)';
      }
      let bstat = r.agent.bridgeConfigured
        ? (r.agent.bridgeOnline ? 'Bridge: online at ' + r.agent.bridgeUrl : 'Bridge: configured but offline -- run "node bridge/server.js"')
        : 'Bridge: not configured -- paste URL + token printed by bridge/server.js';
      if (r.agent.bridgeError) bstat += ' (' + r.agent.bridgeError + ')';
      $('agentBridgeStatus').textContent = bstat;
      renderQuestion(r.agent.question || null);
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
  $('btn-snapshot').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'snapshot' })); });
  $('btn-read').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'read' })); });
  $('btn-shot').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'screenshot' })); });
  $('btn-hud').addEventListener('click', async () => { showOutput(await send({ type: 'oub-local-drive', op: 'hud', show: true, text: 'active', ms: 3000 })); });
  $('btn-clear-feed').addEventListener('click', () => { clearNode(feed); out.textContent = 'Ready.'; });

  stopBtn.addEventListener('click', async () => {
    const next = !paused;
    await chrome.storage.local.set({ paused: next });
    setPausedUi(next);
    addFeedRow(next ? 'STOP activated -- all driving paused' : 'Resumed', true, Date.now());
    setStatus(next ? 'STOP active' : 'Ready');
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

  // Agent engine (OpenCode + local MCP bridge) controls
  $('btn-save-agent').addEventListener('click', async () => {
    const tokenVal = $('agentBridgeToken').value.trim();
    const keyVal = $('agentOcKey').value.trim();
    const payload = {
      type: 'oub-save-agent',
      engine: $('agentEngine').value === 'opencode' ? 'opencode' : 'direct',
      bridgeUrl: $('agentBridgeUrl').value.trim(),
      allowMutatingHttp: $('agentAllowMutating').checked,
      opencode: {
        provider: $('agentOcProvider').value.trim(),
        model: $('agentOcModel').value.trim(),
        variant: $('agentOcVariant').value.trim(),
        baseUrl: $('agentOcBaseUrl').value.trim(),
        sessionKey: $('agentOcSession').value.trim(),
      },
    };
    if (tokenVal) payload.bridgeToken = tokenVal;
    if (keyVal) payload.opencode.apiKey = keyVal;
    const r = await send(payload);
    if (r && r.ok) {
      $('agentBridgeToken').value = '';
      $('agentOcKey').value = '';
      if (tokenVal) $('agentBridgeToken').placeholder = '(saved locally -- leave blank to keep existing token)';
      if (keyVal) $('agentOcKey').placeholder = '(saved locally -- leave blank to keep existing key)';
      setStatus('Agent settings saved (engine=' + payload.engine + ')');
      refreshStatus();
    } else setStatus((r && r.error) || 'Invalid agent settings');
  });

  $('btn-agent-abort').addEventListener('click', async () => {
    const r = await send({ type: 'oub-agent-abort' });
    setStatus(r && r.ok ? 'Abort sent to bridge' : (r && r.error) || 'Abort failed (bridge offline?)');
  });

  async function sendAgentAnswer() {
    const card = $('agentQuestionCard');
    const answer = $('agentAnswerInput').value.trim();
    if (!answer) return;
    const r = await send({ type: 'oub-agent-answer', id: card.dataset.qid, answer });
    if (r && r.ok) {
      $('agentAnswerInput').value = '';
      $('agentQuestionText').textContent = '';
      card.style.display = 'none';
      card.dataset.qid = '';
      questionShown = '';
      setStatus('Reply delivered to agent');
    } else setStatus((r && r.error) || 'Reply failed');
  }
  $('btn-agent-answer').addEventListener('click', sendAgentAnswer);
  $('agentAnswerInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); sendAgentAnswer(); } });
  $('btn-agent-dismiss').addEventListener('click', async () => {
    await send({ type: 'oub-agent-answer', clear: true });
    $('agentAnswerInput').value = '';
    $('agentQuestionText').textContent = '';
    questionShown = '';
    $('agentQuestionCard').style.display = 'none';
    setStatus('Question dismissed');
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
    if (msg && msg.type === 'oub-activity-update' && msg.entry) {
      addFeedRow(msg.entry.text, msg.entry.ok, msg.entry.at);
      if (msg.entry.kind === 'ask') setStatus(msg.entry.text);
    }
    if (msg && msg.type === 'oub-agent-question') {
      renderQuestion(msg.question || null);
    }
  });
  send({ type: 'oub-activity' }).then((r) => {
    if (r && Array.isArray(r.entries)) for (const e of r.entries.slice(-50)) addFeedRow(e.text, e.ok, e.at);
  });

  // ---------------- v2.2: Vault security, Repeater, Net, Audit, OOB, Agent UX ----------------
  function downloadText(filename, text, mime) {
    try {
      const blob = new Blob([String(text == null ? '' : text)], { type: mime || 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.style.display = 'none';
      document.body.appendChild(a);
      a.click();
      setTimeout(() => {
        try { document.body.removeChild(a); } catch { /* ignore */ }
        try { URL.revokeObjectURL(url); } catch { /* ignore */ }
      }, 300);
      return true;
    } catch { return false; }
  }

  async function copyText(text) {
    try { await navigator.clipboard.writeText(String(text == null ? '' : text)); return true; }
    catch { return false; }
  }

  function setSelectValue(sel, value) {
    const v = String(value || '');
    if (!Array.from(sel.options).some((o) => o.value === v)) {
      const opt = document.createElement('option');
      opt.value = v;
      opt.textContent = v;
      sel.appendChild(opt);
    }
    sel.value = v;
  }

  let vaultSecLoaded = false;
  function refreshVaultSecurity(sec) {
    const s = sec || {};
    const el = $('vaultSecStatus');
    if (s.locked) {
      el.textContent = 'LOCKED (encrypted' + (s.hasSealed ? ', sealed copy ready' : '') + ')';
      el.style.color = '#fca5a5';
    } else if (s.hasSealed) {
      el.textContent = 'Unlocked (sealed copy exists, auto-lock ' + (s.autoLockMin || 10) + 'm)';
      el.style.color = '#86efac';
    } else {
      el.textContent = 'Unlocked (not encrypted yet)';
      el.style.color = '';
    }
    if (!vaultSecLoaded) {
      vaultSecLoaded = true;
      $('vaultAutoLock').value = String(s.autoLockMin || 10);
    }
  }

  $('btn-vault-lock').addEventListener('click', async () => {
    const pass = $('vaultPass').value;
    const min = Number($('vaultAutoLock').value) || 10;
    const r = await send({ type: 'oub-vault-lock', passphrase: pass, autoLockMin: min });
    if (r && r.ok) {
      $('vaultPass').value = '';
      setStatus('Vault encrypted and locked (auto-lock ' + r.autoLockMin + 'm)');
      refreshStatus();
    } else setStatus((r && r.error) || 'Lock failed');
  });

  $('btn-vault-unlock').addEventListener('click', async () => {
    const pass = $('vaultPass').value;
    const r = await send({ type: 'oub-vault-unlock', passphrase: pass });
    if (r && r.ok) {
      $('vaultPass').value = '';
      setStatus('Vault unlocked (accounts: ' + ((r.accounts || []).join(',') || 'none') + ')');
      refreshStatus();
    } else setStatus((r && r.error) || 'Unlock failed');
  });

  $('btn-vault-backup').addEventListener('click', async () => {
    const r = await send({ type: 'oub-vault-backup-export' });
    if (!r || !r.ok) { setStatus((r && r.error) || 'Backup failed'); return; }
    const copied = await copyText(r.text);
    const dl = downloadText('oub-vault-backup.json', r.text, 'application/json');
    setStatus(copied ? 'Encrypted backup copied to clipboard' : dl ? 'Encrypted backup downloaded' : 'Encrypted backup generated');
  });

  $('btn-vault-import').addEventListener('click', async () => {
    const input = $('vaultImportFile');
    const text = await new Promise((resolve) => {
      const onChange = () => {
        input.removeEventListener('change', onChange);
        const f = input.files && input.files[0];
        if (!f) { resolve(''); return; }
        try { f.text().then((t) => resolve(String(t || '')), () => resolve('')); }
        catch { resolve(''); }
      };
      input.value = '';
      input.addEventListener('change', onChange);
      input.click();
    });
    if (!text) return;
    const r = await send({ type: 'oub-vault-backup-import', text });
    setStatus(r && r.ok ? 'Encrypted backup imported (vault is locked)' : (r && r.error) || 'Import failed');
    refreshStatus();
  });

  $('btn-vault-diff').addEventListener('click', async () => {
    const out = $('vaultDiffOut');
    out.style.display = 'block';
    const r = await send({ type: 'oub-vault-diff', a: 'A', b: 'B' });
    if (!r || !r.ok) { out.textContent = (r && r.error) || 'Diff failed'; return; }
    const lines = [
      'Vault A vs B (cookie names + lengths only)',
      'A cookies: ' + r.aCount + ' | B cookies: ' + r.bCount,
      'only in A: ' + (r.onlyA.join(', ') || 'none'),
      'only in B: ' + (r.onlyB.join(', ') || 'none'),
      'changed: ' + (r.changed.map((c) => c.name + ' (len ' + c.aLen + ' -> ' + c.bLen + ')').join(', ') || 'none'),
      'same: ' + r.sameCount,
      'risky differences: ' + r.risky,
    ];
    out.textContent = lines.join('\n');
    setStatus('Vault A vs B: ' + r.risky + ' risky cookie difference(s)');
  });

  // ---- OOB collector panel ----
  async function refreshOobStatus() {
    const r = await send({ type: 'oub-oob-status' });
    if (r && r.ok && r.active) {
      $('oobUrl').value = r.url || '';
      $('oobStatus').textContent = 'Collector active: ' + (r.url || '');
    }
  }

  $('btn-oob-start').addEventListener('click', async () => {
    const r = await send({ type: 'oub-oob-start' });
    if (r && r.ok) {
      $('oobUrl').value = r.url || '';
      $('oobStatus').textContent = 'Collector active: ' + (r.url || '') + (r.note ? ' | ' + r.note : '');
      setStatus('OOB collector started');
    } else {
      $('oobStatus').textContent = (r && r.error) || 'OOB start failed';
      setStatus((r && r.error) || 'OOB start failed');
    }
  });

  $('btn-oob-check').addEventListener('click', async () => {
    const r = await send({ type: 'oub-oob-check' });
    const wrap = $('oobHits');
    clearNode(wrap);
    if (!r || !r.ok) { $('oobStatus').textContent = (r && r.error) || 'OOB check failed'; return; }
    $('oobStatus').textContent = 'Hits: ' + (r.count || 0);
    for (const h of (r.hits || []).slice(-30).reverse()) {
      const box = document.createElement('div');
      box.className = 'acct-row';
      const top = document.createElement('div');
      top.className = 'acct-top';
      const b = document.createElement('b');
      b.textContent = String(h.method || '') + ' ' + String(h.path || '');
      const m = document.createElement('span');
      m.className = 'muted';
      m.textContent = String(h.ip || '') + ' ' + String(h.ts || '');
      top.appendChild(b);
      top.appendChild(m);
      const pre = document.createElement('pre');
      pre.className = 'mini-pre';
      pre.textContent = String(h.body || '(no body)').slice(0, 600);
      box.appendChild(top);
      box.appendChild(pre);
      wrap.appendChild(box);
    }
    setStatus('OOB hits: ' + (r.count || 0));
  });

  $('btn-oob-copy').addEventListener('click', async () => {
    const u = $('oobUrl').value.trim();
    if (!u) { setStatus('Start the OOB collector first'); return; }
    setStatus(await copyText(u) ? 'OOB URL copied' : 'Clipboard blocked');
  });

  $('btn-oob-template').addEventListener('click', async () => {
    const u = $('oobUrl').value.trim();
    if (!u) { setStatus('Start the OOB collector first'); return; }
    const tpl = u + '/ssrf?url=http://169.254.169.254/latest/meta-data/';
    setStatus(await copyText(tpl) ? 'SSRF payload template copied' : 'Clipboard blocked');
  });

  // ---- Repeater + matrix + findings ----
  let lastRepeater = null;
  let lastFindingId = '';

  async function refreshRepeaterIdentities() {
    const r = await send({ type: 'oub-repeater-identities' });
    const sel = $('repeaterIdentity');
    if (!r || !r.ok) {
      $('repeaterHost').textContent = 'out-of-scope';
      setSelectValue(sel, 'jar');
      return;
    }
    $('repeaterHost').textContent = r.host || '-';
    const prev = sel.value || 'jar';
    clearNode(sel);
    const add = (value, label) => {
      const opt = document.createElement('option');
      opt.value = value;
      opt.textContent = label;
      sel.appendChild(opt);
    };
    add('jar', 'Browser jar (current tab)');
    add('unauth', 'Unauth');
    for (const slot of (r.vaultSlots || [])) add('vault-' + slot, 'Vault slot ' + slot);
    for (const name of (r.identities || [])) add(name, 'Identity: ' + name);
    setSelectValue(sel, prev);
  }

  function repeaterHeaderArgs() {
    const parsed = TK.parseHeaderLines($('repeaterHeaders').value);
    if (!parsed.ok) return parsed;
    return parsed;
  }

  async function sendRepeater() {
    const hp = repeaterHeaderArgs();
    if (!hp.ok) { $('repeaterStatus').textContent = hp.error; setStatus(hp.error); return; }
    const payload = {
      type: 'oub-repeater-send',
      method: $('repeaterMethod').value,
      url: $('repeaterUrl').value.trim(),
      headers: hp.headers,
      body: $('repeaterBody').value,
      identity: $('repeaterIdentity').value,
      grep: $('repeaterGrep').value.trim(),
    };
    $('repeaterStatus').textContent = 'Sending...';
    const r = await send(payload);
    if (!r || !r.ok) {
      $('repeaterStatus').textContent = (r && r.error) || 'Request failed';
      setStatus((r && r.error) || 'Repeater request failed');
      return;
    }
    lastRepeater = {
      request: { method: payload.method, url: payload.url, headers: hp.headers, body: payload.body },
      response: { status: r.status, len: r.len, timingMs: r.timingMs, headers: r.headers || {}, snippet: r.snippet || '', bodyId: r.bodyId || '' },
    };
    $('repeaterStatus').textContent = 'HTTP ' + r.status + ' | ' + r.len + ' bytes | ' + r.timingMs + ' ms | identity=' + payload.identity;
    const lines = [];
    lines.push(String(payload.method).toUpperCase() + ' ' + payload.url);
    lines.push('Status: ' + r.status + ' (' + r.len + ' bytes, ' + r.timingMs + ' ms)');
    if (Array.isArray(r.redirects) && r.redirects.length) lines.push('Redirects: ' + r.redirects.join(' -> '));
    lines.push('');
    for (const [k, v] of Object.entries(r.headers || {})) lines.push(k + ': ' + v);
    lines.push('');
    lines.push(r.snippet || '(empty body)');
    $('repeaterResp').textContent = lines.join('\n').slice(0, 12000);
    setStatus('Repeater HTTP ' + r.status + ' (' + r.len + ' bytes)');
  }

  async function runRepeaterMatrix() {
    const hp = repeaterHeaderArgs();
    if (!hp.ok) { $('repeaterStatus').textContent = hp.error; setStatus(hp.error); return; }
    const payload = {
      type: 'oub-repeater-matrix',
      method: $('repeaterMethod').value,
      url: $('repeaterUrl').value.trim(),
      headers: hp.headers,
      body: $('repeaterBody').value,
    };
    $('repeaterStatus').textContent = 'Running A/B/unauth matrix...';
    const r = await send(payload);
    const wrap = $('repeaterMatrix');
    clearNode(wrap);
    if (!r || !r.ok) {
      $('repeaterStatus').textContent = (r && r.error) || 'Matrix failed';
      setStatus((r && r.error) || 'Matrix failed');
      return;
    }
    $('repeaterStatus').textContent = 'Matrix: ' + (r.rows || []).length + ' identities, ' + (r.differing || 0) + ' differ from baseline (' + (r.baseline || '?') + ')';
    setStatus('Authz matrix complete: ' + (r.differing || 0) + ' differing row(s)');
    for (const row of (r.rows || [])) {
      const box = document.createElement('div');
      box.className = 'acct-row';
      const top = document.createElement('div');
      top.className = 'acct-top';
      const b = document.createElement('b');
      b.textContent = String(row.identity || '?');
      const tags = document.createElement('div');
      tags.className = 'tags';
      tags.appendChild(makeTag('HTTP ' + (row.status || 'ERR'), row.differsFromBaseline ? 'bad' : 'ok'));
      if (row.differsFromBaseline) tags.appendChild(makeTag('DIFFERS', 'warn'));
      tags.appendChild(makeTag(String(row.len || 0) + 'B'));
      top.appendChild(b);
      top.appendChild(tags);
      const pre = document.createElement('pre');
      pre.className = 'mini-pre';
      pre.textContent = String(row.snippet || row.error || '(no body)').slice(0, 700);
      box.appendChild(top);
      box.appendChild(pre);
      wrap.appendChild(box);
    }
  }

  $('btn-repeater-send').addEventListener('click', sendRepeater);
  $('btn-repeater-matrix').addEventListener('click', runRepeaterMatrix);
  $('btn-repeater-refresh-id').addEventListener('click', refreshRepeaterIdentities);
  $('btn-repeater-import').addEventListener('click', () => {
    const raw = window.prompt('Paste cURL command:');
    if (!raw) return;
    const p = TK.parseCurl(raw);
    if (!p.ok) { setStatus(p.error || 'Invalid cURL'); return; }
    setSelectValue($('repeaterMethod'), p.method);
    $('repeaterUrl').value = p.url;
    $('repeaterHeaders').value = TK.headersToLines(p.headers);
    $('repeaterBody').value = p.body || '';
    setStatus('cURL imported into Repeater');
  });
  $('btn-repeater-export-curl').addEventListener('click', async () => {
    const hp = repeaterHeaderArgs();
    if (!hp.ok) { setStatus(hp.error); return; }
    const curl = TK.buildCurl({
      method: $('repeaterMethod').value,
      url: $('repeaterUrl').value.trim(),
      headers: hp.headers,
      body: $('repeaterBody').value,
    });
    setStatus(await copyText(curl) ? 'cURL copied to clipboard' : 'Clipboard blocked');
  });
  $('btn-repeater-shot').addEventListener('click', async () => {
    let id = lastFindingId;
    if (!id) {
      const entered = window.prompt('Finding ID for screenshot evidence (e.g. F1):');
      if (!entered) return;
      id = entered.trim();
    }
    const r = await send({ type: 'oub-finding-screenshot', id: String(id) });
    if (r && r.ok) {
      lastFindingId = r.id;
      setStatus('Screenshot evidence attached to ' + r.id + ' (' + r.shotId + ')');
      refreshFindingsWorkbench();
    } else setStatus((r && r.error) || 'Screenshot failed');
  });
  $('btn-repeater-save-finding').addEventListener('click', async () => {
    if (!lastRepeater) { setStatus('Send a request first'); return; }
    const title = $('findingTitle').value.trim();
    const endpoint = $('findingEndpoint').value.trim() || (lastRepeater.request.method + ' ' + lastRepeater.request.url);
    const impact = $('findingImpact').value.trim();
    const severity = $('findingSeverity').value;
    if (!title || !impact) { setStatus('Finding needs a Title and Impact'); return; }
    const r = await send({
      type: 'oub-repeater-add-finding',
      title, severity, endpoint, impact,
      request: lastRepeater.request,
      response: lastRepeater.response,
    });
    if (r && r.ok) {
      lastFindingId = r.id;
      setStatus('Finding ' + r.id + ' saved locally' + (r.deduped ? ' (deduped)' : ''));
      refreshFindingsWorkbench();
    } else setStatus((r && r.error) || 'Could not save finding');
  });

  // ---- Findings workbench ----
  async function refreshFindingsWorkbench() {
    const wrap = $('fwList');
    if (!wrap) return;
    const r = await send({ type: 'oub-agent-findings' });
    clearNode(wrap);
    if (!r || !r.ok) {
      const m = document.createElement('div');
      m.className = 'muted';
      m.textContent = (r && r.error) || 'Findings unavailable.';
      wrap.appendChild(m);
      return;
    }
    const agentList = r.findings || [];
    if (!agentList.length) {
      const m = document.createElement('div');
      m.className = 'muted';
      m.textContent = 'No findings recorded for ' + (r.host || 'this host') + '. Send a request in Repeater and click Add to Finding.';
      wrap.appendChild(m);
    }
    for (const f of agentList) {
      const box = document.createElement('div');
      box.className = 'acct-row';
      const top = document.createElement('div');
      top.className = 'acct-top';
      const left = document.createElement('div');
      const b = document.createElement('b');
      b.textContent = f.id + ' ' + f.title;
      const sub = document.createElement('div');
      sub.className = 'muted';
      const ev = f.manualEvidence || null;
      sub.textContent = String(f.endpoint || '') + ' | status=' + String(f.status || 'recorded') +
        (f.triage && f.triage.verdict ? ' | triage=' + f.triage.verdict : '') +
        (ev && ev.screenshot ? ' | screenshot=' + ev.screenshot.id : '');
      left.appendChild(b);
      left.appendChild(sub);
      top.appendChild(left);
      const tags = document.createElement('div');
      tags.className = 'tags';
      const sev = String(f.severity || 'info').toLowerCase();
      tags.appendChild(makeTag(sev.toUpperCase(), sev === 'critical' || sev === 'high' ? 'bad' : sev === 'medium' ? 'warn' : 'acc'));
      top.appendChild(tags);
      box.appendChild(top);
      const impact = document.createElement('div');
      impact.className = 'muted';
      impact.textContent = String(f.impact || '').slice(0, 400);
      box.appendChild(impact);
      const ctrls = document.createElement('div');
      ctrls.className = 'ctrls';
      const mk = (label, cls, fn) => {
        const btn = document.createElement('button');
        btn.className = 'btn' + (cls ? ' ' + cls : '');
        btn.type = 'button';
        btn.textContent = label;
        btn.addEventListener('click', fn);
        ctrls.appendChild(btn);
      };
      mk('Valid', '', async () => {
        const x = await send({ type: 'oub-finding-triage', id: f.id, verdict: 'valid', reason: 'Confirmed in Findings Workbench' });
        setStatus(x && x.ok ? 'Triage saved for ' + f.id + ': valid' : (x && x.error) || 'Triage failed');
        refreshFindingsWorkbench();
      });
      mk('False Positive', '', async () => {
        const x = await send({ type: 'oub-finding-triage', id: f.id, verdict: 'false_positive', reason: 'Marked false positive in Findings Workbench' });
        setStatus(x && x.ok ? 'Triage saved for ' + f.id + ': false_positive' : (x && x.error) || 'Triage failed');
        refreshFindingsWorkbench();
      });
      mk('Duplicate', '', async () => {
        const x = await send({ type: 'oub-finding-triage', id: f.id, verdict: 'duplicate', reason: 'Marked duplicate in Findings Workbench' });
        setStatus(x && x.ok ? 'Triage saved for ' + f.id + ': duplicate' : (x && x.error) || 'Triage failed');
        refreshFindingsWorkbench();
      });
      mk('Screenshot', '', async () => {
        const x = await send({ type: 'oub-finding-screenshot', id: f.id });
        setStatus(x && x.ok ? 'Screenshot attached to ' + f.id : (x && x.error) || 'Screenshot failed');
        refreshFindingsWorkbench();
      });
      mk('Delete', 'danger', async () => {
        const x = await send({ type: 'oub-finding-delete', id: f.id });
        setStatus(x && x.ok ? 'Deleted finding ' + f.id : (x && x.error) || 'Delete failed');
        refreshFindingsWorkbench();
      });
      box.appendChild(ctrls);
      wrap.appendChild(box);
    }
  }

  $('btn-fw-refresh').addEventListener('click', refreshFindingsWorkbench);
  $('btn-fw-export-md').addEventListener('click', async () => {
    const r = await send({ type: 'oub-agent-findings' });
    if (!r || !r.ok) { setStatus((r && r.error) || 'Findings unavailable'); return; }
    const md = TK.findingsMarkdown(r.findings || [], {
      host: r.host || 'unknown',
      generatedAt: new Date().toISOString(),
      passive: r.passive || [],
    });
    const name = 'oub-findings-' + String(r.host || 'host').replace(/[^a-z0-9.-]/gi, '_') + '.md';
    const copied = await copyText(md);
    const dl = downloadText(name, md, 'text/markdown');
    setStatus(dl ? 'Findings Markdown exported (' + name + ')' : copied ? 'Findings Markdown copied' : 'Markdown export failed');
  });

  // ---- Passive audit + endpoint map ----
  function renderEndpoints(eps) {
    const list = Array.isArray(eps) ? eps : [];
    $('endpointMapOut').textContent = list.length
      ? list.slice(0, 120).map((e) => '[' + String(e.type || 'path') + '] ' + String(e.url || '') + (e.kinds && e.kinds.length ? ' (' + e.kinds.join(',') + ')' : '')).join('\n')
      : 'Endpoint map empty.';
  }

  function renderPassiveReport(rep) {
    const tags = $('passiveAuditCounts');
    const wrap = $('passiveAuditFindings');
    const hints = $('passiveAuditHints');
    const hintLabel = $('passiveAuditHintLabel');
    clearNode(tags);
    clearNode(wrap);
    if (hints) clearNode(hints);
    if (hintLabel) hintLabel.style.display = 'none';
    if (!rep) {
      $('passiveAuditStatus').textContent = 'No passive scan yet.';
      return;
    }
    const jsHints = Array.isArray(rep.jsHints) ? rep.jsHints : [];
    $('passiveAuditStatus').textContent = 'Last scan: ' + String(rep.url || '') + ' | ' + (rep.findingCount || 0) + ' finding(s), ' + (rep.endpointCount || 0) + ' endpoint(s), ' + jsHints.length + ' JS hint(s)' + (rep.domAvailable === false ? ' (DOM unavailable)' : '');
    const counts = rep.counts || {};
    for (const k of ['critical', 'high', 'medium', 'low', 'info']) {
      if (counts[k]) tags.appendChild(makeTag(k + ': ' + counts[k], k === 'critical' || k === 'high' ? 'bad' : k === 'medium' ? 'warn' : k === 'low' ? '' : 'acc'));
    }
    for (const f of (rep.findings || []).slice(0, 60)) {
      const box = document.createElement('div');
      box.className = 'acct-row';
      const top = document.createElement('div');
      top.className = 'acct-top';
      const b = document.createElement('b');
      b.textContent = String(f.title || f.id || 'finding');
      const sev = String(f.severity || 'info').toLowerCase();
      top.appendChild(b);
      top.appendChild(makeTag(sev.toUpperCase(), sev === 'critical' || sev === 'high' ? 'bad' : sev === 'medium' ? 'warn' : 'acc'));
      const det = document.createElement('div');
      det.className = 'muted';
      det.textContent = String(f.detail || '') + (f.evidence ? ' [' + String(f.evidence).slice(0, 120) + ']' : '');
      box.appendChild(top);
      box.appendChild(det);
      wrap.appendChild(box);
    }
    if (jsHints.length) {
      if (hintLabel) hintLabel.style.display = 'block';
      for (const h of jsHints.slice(0, 60)) {
        const row = document.createElement('div');
        row.className = 'acct-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        const b = document.createElement('b');
        b.textContent = String(h.label || 'JS hint');
        const tags2 = document.createElement('div');
        tags2.className = 'tags';
        tags2.appendChild(makeTag(String(h.category || 'hint'), 'warn'));
        if (Number(h.count) > 1) tags2.appendChild(makeTag('x' + Number(h.count)));
        top.appendChild(b);
        top.appendChild(tags2);
        row.appendChild(top);
        if (h.sample) {
          const sm = document.createElement('div');
          sm.className = 'mono';
          sm.textContent = String(h.sample);
          row.appendChild(sm);
        }
        if (hints) hints.appendChild(row);
      }
    }
  }

  async function refreshPassiveAudit() {
    const r = await send({ type: 'oub-audit-state' });
    if (!r || !r.ok) {
      $('passiveAuditStatus').textContent = (r && r.error) || 'Out of scope / no active tab';
      return;
    }
    renderPassiveReport(r.report || null);
    renderEndpoints(r.endpoints || []);
  }

  $('btn-passive-audit').addEventListener('click', async () => {
    $('passiveAuditStatus').textContent = 'Scanning active in-scope tab...';
    const r = await send({ type: 'oub-passive-audit' });
    if (!r || !r.ok) {
      $('passiveAuditStatus').textContent = (r && r.error) || 'Passive audit failed';
      setStatus((r && r.error) || 'Passive audit failed');
      return;
    }
    renderPassiveReport({
      url: r.report.url,
      counts: r.report.counts,
      findingCount: r.report.findings.length,
      endpointCount: r.report.endpointCount,
      findings: r.report.findings,
      jsHintCount: (r.report.jsHints || []).length,
      jsHints: r.report.jsHints || [],
      domAvailable: true,
    });
    renderEndpoints(r.endpoints || []);
    setStatus('Passive audit: ' + r.report.findings.length + ' finding(s), ' + r.report.endpointCount + ' endpoint(s), ' + (r.report.jsHints || []).length + ' JS hint(s)');
  });

  // ---- v2.3: Probe checklist (class battery) ----
  function initProbeClasses() {
    const sel = $('probeClass');
    if (!sel || !PC || typeof PC.list !== 'function') return;
    clearNode(sel);
    for (const c of PC.list()) {
      const opt = document.createElement('option');
      opt.value = c.id;
      opt.textContent = (c.p1 ? '[P1] ' : '') + c.id + ' -- ' + c.title + ' (' + c.scenarioCount + ')';
      sel.appendChild(opt);
    }
    if (PC.find('access-control')) sel.value = 'access-control';
  }

  function showProbeChecklist() {
    if (!PC || typeof PC.find !== 'function') {
      $('probeOut').textContent = 'Probe checklist data not loaded.';
      return '';
    }
    const cls = PC.find($('probeClass').value);
    if (!cls) { $('probeOut').textContent = 'Unknown class.'; return ''; }
    const text = PC.format(cls);
    $('probeOut').textContent = text;
    $('probeStatus').textContent = 'Class ' + cls.id + ': ' + (cls.scenarios || []).length + ' scenarios (lead-only; never a finding; in-scope read-only probes only).';
    return text;
  }

  $('btn-probe-show').addEventListener('click', showProbeChecklist);
  $('btn-probe-copy').addEventListener('click', async () => {
    const text = showProbeChecklist() || $('probeOut').textContent;
    setStatus(await copyText(text) ? 'Probe checklist copied' : 'Clipboard blocked');
  });

  // ---- Network capture + HAR ----
  async function refreshNetList() {
    const payload = {
      type: 'oub-net-list',
      urlContains: $('netFilterUrl').value.trim(),
      method: $('netFilterMethod').value,
      status: $('netFilterStatus').value.trim(),
      limit: 120,
    };
    const r = await send(payload);
    const wrap = $('netList');
    clearNode(wrap);
    if (!r || !r.ok) {
      $('netStatus').textContent = (r && r.error) || 'Network list unavailable';
      return;
    }
    $('netHost').textContent = r.host || '-';
    const onlyId = $('netOnlyId').checked;
    const entries = (r.entries || []).filter((e) => !onlyId || e.idBearing).reverse();
    $('netStatus').textContent = (r.recording ? 'Recording' : 'Idle') + ' | ' + entries.length + ' shown / ' + (r.total || 0) + ' stored';
    if (!entries.length) {
      const m = document.createElement('div');
      m.className = 'muted';
      m.textContent = 'No captured requests match.';
      wrap.appendChild(m);
      return;
    }
    for (const e of entries.slice(0, 120)) {
      const box = document.createElement('div');
      box.className = 'acct-row';
      const top = document.createElement('div');
      top.className = 'acct-top';
      const left = document.createElement('div');
      const b = document.createElement('b');
      b.textContent = String(e.method || 'GET') + ' ' + String(e.status || 0);
      const sub = document.createElement('div');
      sub.className = 'net-url';
      sub.textContent = String(e.url || '');
      left.appendChild(b);
      left.appendChild(sub);
      top.appendChild(left);
      const tags = document.createElement('div');
      tags.className = 'tags';
      if (e.idBearing) tags.appendChild(makeTag('ID', 'warn'));
      tags.appendChild(makeTag(String(e.type || 'other')));
      top.appendChild(tags);
      box.appendChild(top);
      const ctrls = document.createElement('div');
      ctrls.className = 'ctrls';
      const toRep = document.createElement('button');
      toRep.className = 'btn';
      toRep.type = 'button';
      toRep.textContent = 'To Repeater';
      toRep.addEventListener('click', () => {
        setSelectValue($('repeaterMethod'), String(e.method || 'GET').toUpperCase());
        $('repeaterUrl').value = String(e.url || '');
        setStatus('Request loaded into Repeater');
        const tabBtn = document.querySelector('.tab[data-tab="repeater"]');
        if (tabBtn) tabBtn.click();
      });
      ctrls.appendChild(toRep);
      box.appendChild(ctrls);
      wrap.appendChild(box);
    }
  }

  $('btn-net-start').addEventListener('click', async () => {
    const r = await send({ type: 'oub-net-start' });
    $('netStatus').textContent = r && r.ok ? 'Capture started on ' + r.host : (r && r.error) || 'Capture start failed';
    setStatus(r && r.ok ? 'Network capture started' : (r && r.error) || 'Capture start failed');
    setTimeout(refreshNetList, 400);
  });
  $('btn-net-stop').addEventListener('click', async () => {
    const r = await send({ type: 'oub-net-stop' });
    setStatus(r && r.ok ? 'Capture stopped (' + (r.captured || 0) + ' entries)' : (r && r.error) || 'Stop failed');
    refreshNetList();
  });
  $('btn-net-list').addEventListener('click', refreshNetList);
  $('btn-net-clear').addEventListener('click', async () => {
    const r = await send({ type: 'oub-net-clear' });
    setStatus(r && r.ok ? 'Cleared network log' : (r && r.error) || 'Clear failed');
    refreshNetList();
  });
  $('btn-net-har').addEventListener('click', async () => {
    const r = await send({ type: 'oub-net-har' });
    if (!r || !r.ok) { setStatus((r && r.error) || 'HAR export failed'); return; }
    const text = JSON.stringify(r.har, null, 2);
    const name = 'oub-' + String(r.host || 'host').replace(/[^a-z0-9.-]/gi, '_') + '.har';
    const ok = downloadText(name, text, 'application/json');
    setStatus(ok ? 'HAR exported (' + r.count + ' entries): ' + name : 'HAR download blocked');
  });

  // ---- Agent UX: model presets, connection test, session history ----
  $('agentModelPreset').addEventListener('change', () => {
    const v = $('agentModelPreset').value;
    if (!v) return;
    const parts = v.split('|');
    if (parts[0]) $('agentOcProvider').value = parts[0];
    if (parts[1]) $('agentOcModel').value = parts[1];
    setStatus('Model preset applied -- click Save Agent Settings');
  });

  $('btn-agent-test').addEventListener('click', async () => {
    $('agentTestOut').textContent = 'Testing bridge /agent/status...';
    const r = await send({ type: 'oub-agent-test' });
    if (r && r.ok) {
      const st = r.status || {};
      const oc = st.opencode || {};
      $('agentTestOut').textContent = 'Online | bridge v' + (st.version || '?') + ' | ' + (r.latencyMs || 0) + ' ms | extensionConnected=' + !!st.extensionConnected + ' | opencodeAvailable=' + !!oc.available + ' | activeRuns=' + (st.activeRuns || 0) + ' | pendingJobs=' + (st.pendingJobs || 0);
      setStatus('Bridge online at ' + r.bridgeUrl);
    } else {
      $('agentTestOut').textContent = 'Offline: ' + ((r && r.error) || 'bridge unreachable');
      setStatus((r && r.error) || 'Bridge test failed');
    }
  });

  async function refreshAgentHistory() {
    const wrap = $('agentHistoryList');
    if (!wrap) return;
    const r = await send({ type: 'oub-agent-history', action: 'list' });
    clearNode(wrap);
    const list = (r && Array.isArray(r.history)) ? r.history.slice().reverse() : [];
    if (!list.length) {
      const m = document.createElement('div');
      m.className = 'muted';
      m.textContent = 'No agent turns recorded yet.';
      wrap.appendChild(m);
      return;
    }
    for (const h of list) {
      const box = document.createElement('div');
      box.className = 'acct-row';
      const top = document.createElement('div');
      top.className = 'acct-top';
      const b = document.createElement('b');
      b.textContent = (h.ok ? '[ok] ' : '[x] ') + String(h.engine || 'direct') + ' ' + new Date(h.at).toLocaleString();
      top.appendChild(b);
      const p = document.createElement('div');
      p.className = 'muted';
      p.textContent = '> ' + String(h.prompt || '').slice(0, 300);
      const rep = document.createElement('pre');
      rep.className = 'mini-pre';
      rep.textContent = String(h.reply || h.error || '(no reply)').slice(0, 800);
      const ctrls = document.createElement('div');
      ctrls.className = 'ctrls';
      const reuse = document.createElement('button');
      reuse.className = 'btn';
      reuse.type = 'button';
      reuse.textContent = 'Reuse Prompt';
      reuse.addEventListener('click', () => {
        $('prompt').value = String(h.prompt || '');
        $('prompt').focus();
        setStatus('Prompt loaded into composer');
      });
      const del = document.createElement('button');
      del.className = 'btn danger';
      del.type = 'button';
      del.textContent = 'Delete';
      del.addEventListener('click', async () => {
        await send({ type: 'oub-agent-history', action: 'delete', id: h.id });
        refreshAgentHistory();
      });
      ctrls.appendChild(reuse);
      ctrls.appendChild(del);
      box.appendChild(top);
      box.appendChild(p);
      box.appendChild(rep);
      box.appendChild(ctrls);
      wrap.appendChild(box);
    }
  }
  $('btn-agent-history-refresh').addEventListener('click', refreshAgentHistory);
  $('btn-agent-history-clear').addEventListener('click', async () => {
    await send({ type: 'oub-agent-history', action: 'clear' });
    refreshAgentHistory();
    setStatus('Agent history cleared');
  });

  initProbeClasses();
  refreshStatus();
  setInterval(refreshStatus, 5000);
})();
