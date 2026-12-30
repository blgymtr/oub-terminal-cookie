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
  let lastReconReport = null;
  let lastReconTabId = 0;
  let lastReconHost = '';
  let pendingConfirms = [];
  let pendingHandovers = [];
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

  // FAZ 5.5 -- human handover prompts (agent paused, operator acts in the real browser).
  function renderHandovers() {
    const bar = $('handoverBar');
    if (!bar) return;
    const textEl = $('handoverText');
    if (!pendingHandovers.length) {
      bar.classList.remove('show');
      if (textEl) textEl.textContent = '';
      return;
    }
    const list = pendingHandovers.slice(-3).reverse();
    const now = Date.now();
    const lines = [];
    for (const h of list) {
      let line = String(h.instruction || '');
      if (h.host) line += ' -- ' + String(h.host);
      if (h.expiresAt) {
        const remSec = Math.max(0, Math.round((Number(h.expiresAt) - now) / 1000));
        line += ' (' + remSec + 's left)';
      }
      lines.push(line);
    }
    if (textEl) textEl.textContent = lines.join('  |  ');
    bar.classList.add('show');
  }

  function newestHandoverId() {
    return pendingHandovers.length ? String(pendingHandovers[pendingHandovers.length - 1].id || '') : '';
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

  function renderReconEmpty(box, msg) {
    clearNode(box);
    const m = document.createElement('div');
    m.className = 'muted';
    m.textContent = msg;
    box.appendChild(m);
  }

  function renderRecon() {
    const sumBox = $('reconSummary');
    const truncBanner = $('reconTruncBanner');
    const secBox = $('reconSecretsList');
    const pubBox = $('reconPublicList');
    const smBox = $('reconSourceMapsList');
    const epBox = $('reconEndpointsList');
    const bktBox = $('reconBucketsList');
    const techBox = $('reconTechList');
    const csvBtn = $('btn-recon-csv');
    if (!sumBox || !secBox || !pubBox || !epBox || !bktBox || !techBox) return;

    const rpt = lastReconReport;
    if (!rpt) {
      if (csvBtn) csvBtn.disabled = true;
      if (truncBanner) { truncBanner.textContent = ''; truncBanner.classList.remove('show'); }
      clearNode(sumBox);
      const hint = document.createElement('span');
      hint.className = 'muted';
      hint.textContent = 'Click Scan Tab (Passive) on an explicitly in-scope tab. Zero network requests are sent.';
      sumBox.appendChild(hint);
      if ($('reconSecretsCount')) $('reconSecretsCount').textContent = '0';
      if ($('reconPublicCount')) $('reconPublicCount').textContent = '0';
      if ($('reconEndpointsCount')) $('reconEndpointsCount').textContent = '0';
      if ($('reconBucketsCount')) $('reconBucketsCount').textContent = '0';
      if ($('reconTechCount')) $('reconTechCount').textContent = '0';
      if (smBox) clearNode(smBox);
      renderReconEmpty(secBox, 'No secrets scanned yet. Raw values stay in RAM only until human clicks Reveal.');
      renderReconEmpty(pubBox, 'Publishable client keys and site keys appear here, separated from Secrets.');
      renderReconEmpty(epBox, 'Discovered routes, API paths, forms, and sourceMappingURL notices (never downloaded).');
      renderReconEmpty(bktBox, 'Cloud storage references (AWS S3, GCS, Azure Blob) reported passively without probing.');
      renderReconEmpty(techBox, 'Observed technologies with concrete evidence and zero guessed versions.');
      return;
    }

    if (csvBtn) csvBtn.disabled = false;
    const q = ($('reconFilter') ? $('reconFilter').value : '').trim().toLowerCase();
    const counts = rpt.counts || {};

    clearNode(sumBox);
    sumBox.appendChild(makeTag('EP:' + (counts.endpoints | 0), 'acc'));
    sumBox.appendChild(makeTag('SEC:' + (counts.secrets | 0), (counts.secrets | 0) > 0 ? 'bad' : ''));
    sumBox.appendChild(makeTag('PUB:' + (counts.publicByDesign | 0), 'ok'));
    sumBox.appendChild(makeTag('BKT:' + (counts.buckets | 0), (counts.buckets | 0) > 0 ? 'warn' : ''));
    sumBox.appendChild(makeTag('TECH:' + (counts.technologies | 0), 'acc'));
    if ((counts.sourceMaps | 0) > 0) sumBox.appendChild(makeTag('SMAP:' + (counts.sourceMaps | 0), 'warn'));
    if (typeof rpt.durationMs === 'number') sumBox.appendChild(makeTag(String(Math.round(rpt.durationMs)) + 'ms'));

    if (truncBanner) {
      if (rpt.truncated) {
        const reasons = Array.isArray(rpt.truncationReasons) && rpt.truncationReasons.length
          ? rpt.truncationReasons.join(', ')
          : 'budget_limit';
        truncBanner.textContent = 'TRUNCATED: passive scan hit safety limits (' + reasons + '). Showing bounded results.';
        truncBanner.classList.add('show');
      } else {
        truncBanner.textContent = '';
        truncBanner.classList.remove('show');
      }
    }

    // 1. Secrets (masked; human-click-only Reveal displays raw value transiently in DOM ONLY)
    const secrets = (Array.isArray(rpt.secrets) ? rpt.secrets : []).filter((s) => {
      if (!q) return true;
      return (String(s.type || '') + ' ' + String(s.prefix || '') + ' ' + String(s.source || '') + ' ' + String(s.encoding || '')).toLowerCase().includes(q);
    });
    if ($('reconSecretsCount')) $('reconSecretsCount').textContent = String(secrets.length);
    if (!secrets.length) {
      renderReconEmpty(secBox, 'No secrets detected.');
    } else {
      clearNode(secBox);
      for (const s of secrets.slice(0, 100)) {
        const row = document.createElement('div');
        row.className = 'acct-row recon-secret-row';
        row.dataset.secretId = String(s.id || '');

        const top = document.createElement('div');
        top.className = 'acct-top';
        const leftTags = document.createElement('div');
        leftTags.className = 'tags';
        leftTags.appendChild(makeTag(s.type || 'secret', 'bad'));
        leftTags.appendChild(makeTag(s.confidence || 'medium', s.confidence === 'high' ? 'warn' : ''));
        if (s.encoding && s.encoding !== 'raw') leftTags.appendChild(makeTag(s.encoding, 'acc'));

        const revBtn = document.createElement('button');
        revBtn.type = 'button';
        revBtn.className = 'btn warn btn-recon-reveal';
        revBtn.dataset.secretId = String(s.id || '');
        revBtn.textContent = 'Reveal';

        top.appendChild(leftTags);
        top.appendChild(revBtn);

        const maskedLine = document.createElement('div');
        maskedLine.className = 'recon-val';
        maskedLine.textContent = String(s.prefix || '').slice(0, 4) + '... (len=' + String(s.length | 0) + ')';

        const srcLine = document.createElement('div');
        srcLine.className = 'recon-meta';
        srcLine.textContent = 'source: ' + String(s.source || '');

        const rawHolder = document.createElement('div');
        rawHolder.className = 'recon-raw-holder';

        revBtn.addEventListener('click', async () => {
          if (rawHolder.firstChild) {
            clearNode(rawHolder);
            revBtn.textContent = 'Reveal';
            return;
          }
          const res = await send({ type: 'oub-recon-reveal', id: s.id, tabId: lastReconTabId });
          if (!res || !res.ok || typeof res.value !== 'string') {
            setStatus((res && res.error) || 'Secret no longer in RAM (rescan tab)');
            return;
          }
          clearNode(rawHolder);
          const box = document.createElement('div');
          box.className = 'recon-raw-box';
          const note = document.createElement('span');
          note.className = 'recon-raw-note';
          note.textContent = 'TRANSIENT DOM REVEAL (NOT SAVED TO STORAGE OR CSV)';
          const code = document.createElement('code');
          code.className = 'recon-raw-val';
          code.textContent = res.value;
          box.appendChild(note);
          box.appendChild(code);
          rawHolder.appendChild(box);
          revBtn.textContent = 'Hide';
        });

        row.appendChild(top);
        row.appendChild(maskedLine);
        row.appendChild(srcLine);
        row.appendChild(rawHolder);
        secBox.appendChild(row);
      }
    }

    // 2. Public-by-Design Keys (strictly separate section & badge, never mixed into Secrets)
    const pubs = (Array.isArray(rpt.publicByDesign) ? rpt.publicByDesign : []).filter((p) => {
      if (!q) return true;
      return (String(p.type || '') + ' ' + String(p.prefix || '') + ' ' + String(p.source || '')).toLowerCase().includes(q);
    });
    if ($('reconPublicCount')) $('reconPublicCount').textContent = String(pubs.length);
    if (!pubs.length) {
      renderReconEmpty(pubBox, 'No public-by-design keys detected.');
    } else {
      clearNode(pubBox);
      for (const p of pubs.slice(0, 100)) {
        const row = document.createElement('div');
        row.className = 'acct-row recon-public-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        const tags = document.createElement('div');
        tags.className = 'tags';
        tags.appendChild(makeTag('PUBLIC-BY-DESIGN', 'ok'));
        tags.appendChild(makeTag(p.type || 'client-key', 'acc'));
        top.appendChild(tags);
        const val = document.createElement('div');
        val.className = 'recon-val';
        val.textContent = String(p.prefix || '').slice(0, 4) + '... (len=' + String(p.length | 0) + ')';
        const src = document.createElement('div');
        src.className = 'recon-meta';
        src.textContent = 'source: ' + String(p.source || '');
        row.appendChild(top);
        row.appendChild(val);
        row.appendChild(src);
        pubBox.appendChild(row);
      }
    }

    // 3. Source Map Notices (notice only -- never downloaded) & Endpoints
    const smaps = Array.isArray(rpt.sourceMaps) ? rpt.sourceMaps : [];
    if (smBox) {
      clearNode(smBox);
      for (const sm of smaps.slice(0, 20)) {
        const n = document.createElement('div');
        n.className = 'recon-sm-notice';
        n.textContent = 'sourceMappingURL (notice only, NOT downloaded): ' + String(sm.sourceMappingURL || '') + ' @ ' + String(sm.source || '');
        smBox.appendChild(n);
      }
    }
    const eps = (Array.isArray(rpt.endpoints) ? rpt.endpoints : []).filter((e) => {
      if (!q) return true;
      return (String(e.method || '') + ' ' + String(e.path || '') + ' ' + String(e.source || '') + ' ' + (Array.isArray(e.params) ? e.params.join(' ') : '')).toLowerCase().includes(q);
    });
    if ($('reconEndpointsCount')) $('reconEndpointsCount').textContent = String(eps.length);
    if (!eps.length) {
      renderReconEmpty(epBox, 'No endpoints detected.');
    } else {
      clearNode(epBox);
      for (const e of eps.slice(0, 120)) {
        const row = document.createElement('div');
        row.className = 'acct-row recon-endpoint-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        const tags = document.createElement('div');
        tags.className = 'tags';
        tags.appendChild(makeTag(e.method || 'UNKNOWN', e.method === 'DELETE' ? 'bad' : (e.method === 'POST' || e.method === 'PUT' || e.method === 'PATCH' ? 'warn' : 'ok')));
        tags.appendChild(makeTag(e.confidence || 'low'));
        if (e.kind) tags.appendChild(makeTag(e.kind, 'acc'));
        top.appendChild(tags);
        const pathEl = document.createElement('div');
        pathEl.className = 'recon-val';
        pathEl.textContent = String(e.path || e.url || '');
        const meta = document.createElement('div');
        meta.className = 'recon-meta';
        const pList = Array.isArray(e.params) && e.params.length ? 'params: ' + e.params.join(', ') + ' | ' : '';
        meta.textContent = pList + 'source: ' + String(e.source || '');
        row.appendChild(top);
        row.appendChild(pathEl);
        row.appendChild(meta);
        epBox.appendChild(row);
      }
    }

    // 4. Cloud Storage Buckets (report-only)
    const buckets = (Array.isArray(rpt.buckets) ? rpt.buckets : []).filter((b) => {
      if (!q) return true;
      return (String(b.provider || '') + ' ' + String(b.bucket || '') + ' ' + String(b.url || '') + ' ' + String(b.source || '')).toLowerCase().includes(q);
    });
    if ($('reconBucketsCount')) $('reconBucketsCount').textContent = String(buckets.length);
    if (!buckets.length) {
      renderReconEmpty(bktBox, 'No cloud storage bucket references detected.');
    } else {
      clearNode(bktBox);
      for (const b of buckets.slice(0, 80)) {
        const row = document.createElement('div');
        row.className = 'acct-row recon-bucket-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        const tags = document.createElement('div');
        tags.className = 'tags';
        tags.appendChild(makeTag(b.provider || 'bucket', 'warn'));
        tags.appendChild(makeTag('REPORT-ONLY', 'acc'));
        top.appendChild(tags);
        const urlEl = document.createElement('div');
        urlEl.className = 'recon-val';
        urlEl.textContent = String(b.url || b.bucket || '');
        const meta = document.createElement('div');
        meta.className = 'recon-meta';
        meta.textContent = 'bucket: ' + String(b.bucket || '') + ' | source: ' + String(b.source || '');
        row.appendChild(top);
        row.appendChild(urlEl);
        row.appendChild(meta);
        bktBox.appendChild(row);
      }
    }

    // 5. Technologies (evidence-backed, no guessed version)
    const techs = (Array.isArray(rpt.technologies) ? rpt.technologies : []).filter((t) => {
      if (!q) return true;
      const evStr = Array.isArray(t.evidence) ? t.evidence.map((x) => x.detail).join(' ') : '';
      return (String(t.name || '') + ' ' + String(t.category || '') + ' ' + String(t.version || '') + ' ' + evStr).toLowerCase().includes(q);
    });
    if ($('reconTechCount')) $('reconTechCount').textContent = String(techs.length);
    if (!techs.length) {
      renderReconEmpty(techBox, 'No technology fingerprints observed.');
    } else {
      clearNode(techBox);
      for (const t of techs.slice(0, 80)) {
        const row = document.createElement('div');
        row.className = 'acct-row recon-tech-row';
        const top = document.createElement('div');
        top.className = 'acct-top';
        const tags = document.createElement('div');
        tags.className = 'tags';
        tags.appendChild(makeTag(t.name || 'tech', 'acc'));
        if (t.version) tags.appendChild(makeTag('v' + t.version, 'ok'));
        if (t.category) tags.appendChild(makeTag(t.category));
        top.appendChild(tags);
        row.appendChild(top);
        const evWrap = document.createElement('div');
        evWrap.className = 'recon-ev-list';
        for (const ev of Array.isArray(t.evidence) ? t.evidence.slice(0, 6) : []) {
          const line = document.createElement('div');
          line.className = 'recon-meta';
          line.textContent = '[' + String(ev.source || 'obs') + '] ' + String(ev.detail || '');
          evWrap.appendChild(line);
        }
        row.appendChild(evWrap);
        techBox.appendChild(row);
      }
    }
  }

  // Tab switching
  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => {
      const tab = btn.dataset.tab;
      for (const b of document.querySelectorAll('.tab')) b.classList.toggle('active', b === btn);
      for (const p of document.querySelectorAll('.panel')) p.classList.toggle('active', p.id === 'tab-' + tab);
      if (tab === 'hunt') renderHunt();
      if (tab === 'findings') { refreshHunt(); refreshHubFindings(); }
      if (tab === 'audit') refreshAudit();
      if (tab === 'vault') refreshStatus();
      if (tab === 'recon') renderRecon();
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

  function paintMode(mode) {
    const m = mode || 'balanced';
    for (const b of document.querySelectorAll('#mcpModeGrid .mode-btn')) {
      b.classList.toggle('active', b.dataset.mode === m);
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
    if (Array.isArray(r.pendingHandovers)) { pendingHandovers = r.pendingHandovers; renderHandovers(); }
    if (Array.isArray(r.pendingApprovals)) { pendingApprovals = r.pendingApprovals; renderApprovals(); }
    if (r.mcp) {
      const wp = $('wsPill');
      if (wp) {
        wp.textContent = r.mcp.ws ? (r.mcp.latencyMs != null ? 'WS ' + r.mcp.latencyMs + 'ms' : 'WS LIVE') : (r.mcp.enabled ? 'WS WAIT' : 'MCP OFF');
        wp.className = 'pill' + (r.mcp.ws ? ' ws-on' : '');
      }
      paintMode(r.mcp.mode);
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

  // Human handover buttons (agent waits on the operator; done = continue, cancel = abort)
  if ($('handoverDone')) $('handoverDone').addEventListener('click', async () => {
    const id = newestHandoverId();
    if (!id) return;
    pendingHandovers = pendingHandovers.filter((h) => h.id !== id);
    renderHandovers();
    await send({ type: 'oub-handover-reply', id, done: true });
    setStatus('Handover marked done -- agent may continue');
  });
  if ($('handoverCancel')) $('handoverCancel').addEventListener('click', async () => {
    const id = newestHandoverId();
    if (!id) return;
    pendingHandovers = pendingHandovers.filter((h) => h.id !== id);
    renderHandovers();
    await send({ type: 'oub-handover-reply', id, done: false });
    setStatus('Handover cancelled');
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

  if ($('btn-recon-scan')) $('btn-recon-scan').addEventListener('click', async () => {
    setStatus('Scanning active in-scope tab passively...');
    const r = await send({ type: 'oub-recon-panel' });
    if (!r || !r.ok || !r.report) {
      lastReconReport = null;
      lastReconTabId = 0;
      lastReconHost = '';
      renderRecon();
      setStatus((r && r.error) || 'Passive recon blocked or failed');
      return;
    }
    lastReconReport = r.report;
    lastReconTabId = Number(r.tabId) || 0;
    lastReconHost = String(r.host || '');
    renderRecon();
    const c = r.report.counts || {};
    setStatus('Passive recon done (' + String(Math.round(r.report.durationMs || 0)) + 'ms): ' + (c.endpoints | 0) + ' ep, ' + (c.secrets | 0) + ' sec, ' + (c.publicByDesign | 0) + ' pub, ' + (c.buckets | 0) + ' bkt, ' + (c.technologies | 0) + ' tech');
    refreshStatus();
  });
  if ($('reconFilter')) $('reconFilter').addEventListener('input', renderRecon);
  if ($('btn-recon-csv')) $('btn-recon-csv').addEventListener('click', () => {
    if (!lastReconReport) { setStatus('Run Scan Tab (Passive) first'); return; }
    const api = globalThis.OubRecon;
    if (!api || typeof api.exportReconCsv !== 'function') { setStatus('Recon CSV exporter unavailable'); return; }
    const csv = api.exportReconCsv(lastReconReport);
    const safeHost = (lastReconHost || 'tab').replace(/[^a-zA-Z0-9.-]/g, '_').slice(0, 48);
    const fname = 'oub-recon-' + safeHost + '-' + Date.now() + '.csv';
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fname;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => { try { URL.revokeObjectURL(url); } catch { /* ignore */ } }, 1500);
    setStatus('Exported CSV (' + fname + ') -- formula-safe, 0 raw secrets');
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
        await refreshStatus();
        // A state broadcast and this refresh can land in either order, and a refresh that was
        // already in flight carries the mode from before the click. The answer we just got is
        // the one the background actually took, so it is painted last.
        paintMode((r.mcpPolicy && r.mcpPolicy.mode) || r.mode);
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
    if (next) { send({ type: 'oub-hunt-stop' }); huntEnd(); }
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
    if (r && r.ok) { lastReconReport = null; lastReconTabId = 0; lastReconHost = ''; renderRecon(); setStatus('Wiped all local vault data & findings'); refreshStatus(); refreshAudit(); }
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

  // FAZ 5.5 -- CAPTCHA solver settings (key stored in chrome.storage.local; never shown again)
  function renderCaptchaSolverStatus(solver) {
    const el = $('captchaSolverStatus');
    if (!el) return;
    const prov = solver && typeof solver.provider === 'string' ? solver.provider : 'none';
    const hasKey = Boolean(solver && solver.hasKey);
    el.textContent = prov + (hasKey ? ' (key saved)' : ' (no key)');
    if ($('captchaSolverProvider')) $('captchaSolverProvider').value = prov;
  }
  async function refreshCaptchaSolver() {
    const r = await send({ type: 'oub-captcha-solver-status' });
    if (r && r.ok && r.solver) renderCaptchaSolverStatus(r.solver);
  }
  if ($('btn-save-captcha-solver')) $('btn-save-captcha-solver').addEventListener('click', async () => {
    const provider = $('captchaSolverProvider') ? $('captchaSolverProvider').value : 'none';
    const payload = { type: 'oub-save-captcha-solver', provider };
    const keyVal = $('captchaSolverKey') ? $('captchaSolverKey').value.trim() : '';
    if (keyVal) payload.apiKey = keyVal;
    const r = await send(payload);
    if (r && r.ok) {
      if ($('captchaSolverKey')) { $('captchaSolverKey').value = ''; $('captchaSolverKey').placeholder = '(saved locally)'; }
      renderCaptchaSolverStatus(r.solver);
      const prov = r.solver && r.solver.provider ? r.solver.provider : 'none';
      setStatus('CAPTCHA solver settings saved (' + prov + ')');
    } else {
      setStatus((r && r.error) || 'Could not save captcha solver settings');
    }
  });


  // --- Start hunt: one-button hunting driven from this panel through the bridge ---
  let huntRunning = false;
  let huntStartedAt = 0;
  let huntToolCount = 0;
  let huntPhase = 'thinking';
  let huntSteps = [];
  let huntFindings = [];
  let hubFindings = [];
  let huntSkills = [];
  let huntTimer = null;

  const HUNT_PHASE_LABEL = {
    thinking: 'Thinking...',
    reading: 'Reading the page',
    tool: 'Running tools',
    note: 'Working',
    done: 'Done',
    blocked: 'Blocked -- needs you',
  };

  function huntStatusText() {
    const label = HUNT_PHASE_LABEL[huntPhase] || 'Working';
    if (!huntRunning) return label;
    const secs = Math.max(0, Math.round((Date.now() - huntStartedAt) / 1000));
    return label + ' - ' + secs + 's - ' + huntToolCount + ' tools';
  }

  function renderHuntSteps() {
    const wrap = $('huntSteps');
    if (!wrap) return;
    clearNode(wrap);
    for (const st of huntSteps.slice(-40)) {
      const row = document.createElement('div');
      row.className = 'hunt-step' + (st.phase === 'done' ? ' done' : (st.phase === 'blocked' ? ' blocked' : ''));
      const ic = document.createElement('span');
      ic.className = 'hs-ic';
      ic.textContent = st.phase === 'done' ? '[ok]' : (st.phase === 'blocked' ? '[!]' : '[>]');
      const tx = document.createElement('span');
      tx.className = 'hs-tx';
      tx.textContent = String(st.title || '') + (st.detail ? ' -- ' + String(st.detail) : '');
      row.appendChild(ic);
      row.appendChild(tx);
      if (st.tool) {
        const tl = document.createElement('span');
        tl.className = 'hs-tool';
        tl.textContent = String(st.tool);
        row.appendChild(tl);
      }
      wrap.appendChild(row);
    }
    wrap.scrollTop = wrap.scrollHeight;
  }

  function renderHunt() {
    const box = document.querySelector('.hunt-box');
    if (box) box.classList.toggle('running', huntRunning);
    const st = $('huntStatus');
    if (st) st.textContent = huntStatusText();
    renderHuntSteps();
  }

  function startHuntTicker() {
    if (huntTimer) return;
    huntTimer = setInterval(() => {
      if (!huntRunning) return;
      const st = $('huntStatus');
      if (st) st.textContent = huntStatusText();
    }, 1000);
  }

  function huntBegin(goal) {
    huntRunning = true;
    huntStartedAt = Date.now();
    huntToolCount = 0;
    huntPhase = 'thinking';
    huntSteps = [];
    const echo = $('huntGoalEcho');
    if (echo) echo.textContent = String(goal || '');
    renderHunt();
    startHuntTicker();
  }

  function huntEnd() {
    huntRunning = false;
    huntPhase = 'thinking';
    renderHunt();
  }

  function findingSevClass(sev) {
    const s = String(sev || 'info').toLowerCase();
    if (s === 'critical' || s === 'high') return 'bad';
    if (s === 'medium') return 'warn';
    return 'acc';
  }

  function renderFindings() {
    const wrap = $('huntFindingsList');
    const counter = $('findingsCount');
    const rows = [];
    for (const f of huntFindings) {
      rows.push({ at: Number(f.at) || 0, severity: f.severity, title: f.title, host: f.host, detail: f.detail, src: 'hunt' });
    }
    for (const f of hubFindings) {
      rows.push({
        at: Number(f.at) || 0,
        severity: f.severity,
        title: String(f.kind || 'finding'),
        host: (f.host || '') + (f.path || ''),
        detail: (f.cookieName ? '[' + f.cookieName + '] ' : '') + (f.detail || ''),
        src: 'passive',
      });
    }
    rows.sort((a, b) => b.at - a.at);
    if (counter) {
      counter.textContent = String(rows.length);
      counter.classList.toggle('zero', rows.length === 0);
    }
    if (!wrap) return;
    clearNode(wrap);
    if (!rows.length) {
      const m = document.createElement('div');
      m.className = 'muted';
      m.textContent = 'No findings yet.';
      wrap.appendChild(m);
      return;
    }
    for (const r of rows.slice(0, 60)) {
      const box = document.createElement('div');
      box.className = 'hunt-find';
      const top = document.createElement('div');
      top.className = 'hunt-find-top';
      top.appendChild(makeTag(String(r.severity || 'info').toUpperCase(), findingSevClass(r.severity)));
      top.appendChild(makeTag(r.src === 'hunt' ? 'HUNT' : 'PASSIVE', r.src === 'hunt' ? 'acc' : ''));
      const ttl = document.createElement('b');
      ttl.textContent = String(r.title || '');
      top.appendChild(ttl);
      box.appendChild(top);
      if (r.host) {
        const h = document.createElement('div');
        h.className = 'muted';
        h.textContent = String(r.host);
        box.appendChild(h);
      }
      if (r.detail) {
        const d = document.createElement('div');
        d.textContent = String(r.detail);
        box.appendChild(d);
      }
      wrap.appendChild(box);
    }
  }

  function applyHuntConfig(cfg) {
    if (!cfg || typeof cfg !== 'object') return;
    if ($('huntAutoTriage') && typeof cfg.autoTriage === 'boolean') $('huntAutoTriage').checked = cfg.autoTriage;
    if ($('huntAutoDraft') && typeof cfg.autoDraft === 'boolean') $('huntAutoDraft').checked = cfg.autoDraft;
    const wh = $('huntWebhook');
    if (wh && Array.isArray(cfg.webhooks) && !wh.value) wh.placeholder = cfg.webhooks[0] || 'https://discord.com/api/webhooks/...';
  }

  async function refreshHunt() {
    const r = await send({ type: 'oub-hunt-status' });
    if (!r || !r.ok) return;
    applyHuntConfig(r.config);
    if (Array.isArray(r.findings)) huntFindings = r.findings;
    if (Array.isArray(r.steps) && r.steps.length) huntSteps = r.steps;
    if (r.hunt && r.hunt.goal) {
      if (!huntRunning) huntBegin(r.hunt.goal);
    } else if (huntRunning && !(r.hunt && r.hunt.goal)) {
      huntEnd();
    }
    renderHunt();
    renderFindings();
  }

  async function refreshHubFindings() {
    const fr = await send({ type: 'oub-findings' });
    hubFindings = (fr && Array.isArray(fr.findings)) ? fr.findings : [];
    renderFindings();
  }

  async function loadHuntSkills() {
    if (huntSkills.length) return huntSkills;
    const r = await send({ type: 'oub-skills' });
    huntSkills = (r && r.ok && Array.isArray(r.skills)) ? r.skills : [];
    return huntSkills;
  }

  function renderHuntSkills() {
    const wrap = $('huntSkills');
    if (!wrap) return;
    clearNode(wrap);
    for (const sk of huntSkills.slice(0, 12)) {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'chip';
      chip.textContent = String(sk.name || sk.id || 'skill');
      chip.addEventListener('click', () => {
        if ($('huntGoal')) $('huntGoal').value = String(sk.goal || sk.name || '');
        wrap.classList.remove('show');
      });
      wrap.appendChild(chip);
    }
    if (!huntSkills.length) {
      const m = document.createElement('span');
      m.className = 'muted';
      m.textContent = 'No skills available.';
      wrap.appendChild(m);
    }
  }

  if ($('btn-start-hunt')) $('btn-start-hunt').addEventListener('click', async () => {
    const goalEl = $('huntGoal');
    const goal = goalEl ? goalEl.value.trim() : '';
    if (!goal) { setStatus('Type what the agent should hunt first'); return; }
    setStatus('Queueing hunt on the bridge...');
    const r = await send({ type: 'oub-hunt-start', goal });
    if (r && r.ok) {
      huntBegin(goal);
      addFeedRow('Start hunt: ' + goal, true, Date.now());
      setStatus(r.delivered ? 'Hunt handed to the agent' : 'Hunt queued -- waiting for the agent to pick it up');
      applyHuntConfig(r.config);
    } else {
      setStatus((r && r.error) || 'Could not start the hunt');
      addFeedRow('Start hunt refused: ' + ((r && r.error) || 'unknown'), false, Date.now());
    }
  });

  if ($('btn-choose-skill')) $('btn-choose-skill').addEventListener('click', async () => {
    const wrap = $('huntSkills');
    if (!wrap) return;
    if (wrap.classList.contains('show')) { wrap.classList.remove('show'); return; }
    await loadHuntSkills();
    renderHuntSkills();
    wrap.classList.add('show');
  });

  if ($('btn-save-hunt')) $('btn-save-hunt').addEventListener('click', async () => {
    const webhook = $('huntWebhook') ? $('huntWebhook').value.trim() : '';
    const r = await send({
      type: 'oub-hunt-config',
      autoTriage: $('huntAutoTriage') ? $('huntAutoTriage').checked : true,
      autoDraft: $('huntAutoDraft') ? $('huntAutoDraft').checked : true,
      webhooks: webhook ? [webhook] : [],
    });
    const el = $('huntCfgStatus');
    if (r && r.ok) {
      applyHuntConfig(r.config);
      if ($('huntWebhook')) $('huntWebhook').value = '';
      const rejected = Array.isArray(r.rejected) ? r.rejected : [];
      const txt = rejected.length ? 'Saved; webhook refused (' + String(rejected[0].code || 'invalid') + ')' : 'Saved';
      if (el) { el.textContent = txt; el.className = rejected.length ? 'muted sync-err' : 'muted'; }
      setStatus('Hunt settings saved' + (rejected.length ? ' -- webhook refused' : ''));
    } else {
      if (el) { el.textContent = (r && r.error) || 'Save failed'; el.className = 'muted sync-err'; }
      setStatus((r && r.error) || 'Could not save hunt settings');
    }
  });

  if ($('btn-findings-refresh')) $('btn-findings-refresh').addEventListener('click', async () => {
    await refreshHunt();
    await refreshHubFindings();
    setStatus('Findings refreshed');
  });

  function onHuntStep(step) {
    if (!step || typeof step !== 'object') return;
    if (!huntRunning) { huntBegin(''); refreshHunt(); }
    huntSteps.push(step);
    while (huntSteps.length > 200) huntSteps.shift();
    if (step.tool) huntToolCount++;
    huntPhase = String(step.phase || 'note');
    renderHunt();
    if (huntPhase === 'done') {
      addFeedRow('Hunt finished: ' + String(step.title || ''), true, Date.now());
      huntEnd();
    }
    if (huntPhase === 'blocked') {
      addFeedRow('Hunt blocked: ' + String(step.title || ''), false, Date.now());
      setStatus('Hunt blocked -- the agent needs you');
    }
  }

  function onHuntFinding(finding) {
    if (!finding || typeof finding !== 'object') return;
    huntFindings.push(finding);
    while (huntFindings.length > 100) huntFindings.shift();
    renderFindings();
    addFeedRow('Finding (' + String(finding.severity || 'info') + '): ' + String(finding.title || ''), true, Date.now());
  }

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
    if (msg.type === 'oub-handover-request' && msg.handover && msg.handover.id) {
      if (!pendingHandovers.some((h) => h.id === msg.handover.id)) pendingHandovers.push(msg.handover);
      renderHandovers();
      setStatus('HUMAN HANDOVER: ' + String(msg.handover.instruction || '').slice(0, 80));
    }
    if (msg.type === 'oub-handover-cleared' && msg.id) {
      pendingHandovers = pendingHandovers.filter((h) => h.id !== msg.id);
      renderHandovers();
    }
    if (msg.type === 'oub-hunt-step' && msg.step) onHuntStep(msg.step);
    if (msg.type === 'oub-hunt-finding' && msg.finding) onHuntFinding(msg.finding);
    if (msg.type === 'oub-hunt-state') {
      if (msg.config) applyHuntConfig(msg.config);
      if (msg.paused === true && huntRunning) huntEnd();
      if (!msg.hunt && !msg.pending && huntRunning && msg.paused === true) huntEnd();
    }
    if (msg.type === 'oub-approval-update' && Array.isArray(msg.pendingApprovals)) { pendingApprovals = msg.pendingApprovals; renderApprovals(); }
    if (msg.type === 'oub-state-update') {
      if (typeof msg.paused === 'boolean') setPausedUi(msg.paused);
      if (Array.isArray(msg.pendingApprovals)) { pendingApprovals = msg.pendingApprovals; renderApprovals(); }
      if (msg.mcpPolicy && typeof msg.mcpPolicy === 'object') {
        paintMode(msg.mcpPolicy.mode);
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
  refreshCaptchaSolver();
  refreshHunt();
  refreshHubFindings();
  setInterval(refreshStatus, 5000);
  setInterval(() => { if (pendingHandovers.length) renderHandovers(); }, 1000);
})();
