'use strict';
// mcp-catalog.js -- Tool catalog for the oub Cookie local MCP bridge (66 iChat-parity tools).
// Universal module: works in the MV3 Service Worker (importScripts) and Node.js (require).
// Pure ASCII, zero dependencies. Descriptions are written for model use.
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.OubMcpCatalog = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  function obj(props, required) {
    const p = {};
    for (const k of Object.keys(props || {})) p[k] = props[k];
    return { type: 'object', properties: p, ...(required && required.length ? { required } : {}) };
  }
  function S(d) { return { type: 'string', description: d || '' }; }
  function N(d) { return { type: 'number', description: d || '' }; }
  function I(d) { return { type: 'integer', description: d || '' }; }
  function B(d) { return { type: 'boolean', description: d || '' }; }
  function A(d, items) { return { type: 'array', items: items || { type: 'string' }, description: d || '' }; }
  function O(d) { return { type: 'object', description: d || '' }; }
  function ENUM(vals, d) { return { type: 'string', enum: vals, description: d || '' }; }

  function T(name, group, description, inputSchema) {
    return { name, group, description, inputSchema: inputSchema || obj({}, []) };
  }

  const tools = [
    // ---- OBSERVE ----
    T('get_page_context', 'browser', 'Structured read of the current page: primary content (nav/sidebar excluded), compose drafts, page type, read quality. The default read tool.', obj({}, [])),
    T('get_page_summary', 'browser', 'URL, title, headings and visible text of the current page (legacy; prefer get_page_context).', obj({}, [])),
    T('get_interactive_snapshot', 'browser', 'List visible interactive elements on the active in-scope tab with integer ids, role, accessible name, type and bounding rect. Use ids with click, type, select, hover, right_click, get_text.', obj({ limit: I('Max elements to return (default 120)') }, [])),
    T('get_text', 'browser', 'Get the visible text of one element by integer id from get_interactive_snapshot or by CSS selector.', obj({ id: I('Element id from get_interactive_snapshot'), selector: S('CSS selector fallback') }, [])),
    T('get_screenshot', 'browser', 'Capture a PNG screenshot of the visible viewport of the active in-scope tab. Pixel coordinates match a 1:1 CSS pixel viewport, so use click_at with the x,y you read.', obj({}, [])),
    T('get_url', 'browser', 'Get just the current page URL and title (cheap position check).', obj({}, [])),
    T('read_mail', 'browser', 'Read-only email from the user-designated mail tab. In oub Cookie this is fail-closed: mail hosts are in PROTECTED_HOSTS and are never touched.', obj({ mode: ENUM(['list', 'unread', 'open', 'thread', 'links', 'search', 'back']), limit: I('Max messages'), query: S('Search query') }, [])),

    // ---- ACT ----
    T('click', 'browser', 'Click an element by integer id (preferred), by visible text, or by CSS selector. Destructive or financial labels are refused. Returns fresh interactive UI after the click.', obj({ id: I('Element id from get_interactive_snapshot'), text: S('Visible accessible name / label to click'), selector: S('CSS selector fallback'), dangerous: B('Marks the click as potentially state-changing (still refused for destructive labels)') }, [])),
    T('click_at', 'browser', 'Trusted mouse click at exact viewport pixel coordinates (x,y) from a screenshot. Use for canvas, maps, custom widgets.', obj({ x: N('Viewport x pixel'), y: N('Viewport y pixel') }, ['x', 'y'])),
    T('press_key', 'browser', 'Press a keyboard key: Enter, Escape, Tab, Backspace, Delete, Home, End, PageUp, PageDown, arrows, a single character, or ctrl/meta/shift/alt combos (e.g. ctrl+a). Optionally target an element first.', obj({ key: S('Key name or single character'), count: I('Repeat count (default 1)'), ctrl: B('Ctrl modifier'), meta: B('Meta modifier'), shift: B('Shift modifier'), alt: B('Alt modifier'), id: I('Optional target element id to focus first'), selector: S('Optional target CSS selector to focus first') }, ['key'])),
    T('hover', 'browser', 'Move the mouse over an element (by id, text or selector) to reveal hover menus or hidden controls.', obj({ id: I('Element id'), text: S('Visible text'), selector: S('CSS selector') }, [])),
    T('right_click', 'browser', 'Right-click an element (by id, text or selector) to open its context menu.', obj({ id: I('Element id'), text: S('Visible text'), selector: S('CSS selector') }, [])),
    T('drag', 'browser', 'Drag from one element/point to another (sliders, reordering, canvas). Specify source and target by id, text, selector or viewport coordinates.', obj({ fromId: I('Source element id'), fromText: S('Source visible text'), fromSelector: S('Source CSS selector'), fromX: N('Source x'), fromY: N('Source y'), toId: I('Target element id'), toText: S('Target visible text'), toSelector: S('Target CSS selector'), toX: N('Target x'), toY: N('Target y') }, [])),
    T('type', 'browser', 'Type text into an input, textarea or contenteditable element by integer id or CSS selector. Replaces existing text by default. Set submit:true to press Enter after typing.', obj({ id: I('Element id'), selector: S('CSS selector fallback'), text: S('Text to enter'), submit: B('Press Enter after typing'), replace: B('Replace existing text (default true)') }, ['text'])),
    T('select', 'browser', 'Select an option value in a native select element by id or selector.', obj({ id: I('Element id'), selector: S('CSS selector fallback'), value: S('Option value to select') }, ['value'])),
    T('scroll', 'browser', 'Scroll the page (direction up/down/top/bottom by amount) or scroll a specific element into view.', obj({ direction: ENUM(['up', 'down', 'top', 'bottom'], 'Scroll direction (default down)'), amount: I('Pixels to scroll (default 500)'), id: I('Optional element id to bring into view'), selector: S('Optional selector to bring into view') }, [])),
    T('navigate', 'browser', 'Navigate the active tab to an in-scope http(s) URL. Out-of-scope and protected hosts are refused by the Scope Guard.', obj({ url: S('In-scope http(s) URL') }, ['url'])),
    T('wait_for', 'browser', 'Wait until a CSS selector or visible text appears on the page, up to timeoutMs (default 8000).', obj({ selector: S('CSS selector to wait for'), text: S('Visible text to wait for'), timeoutMs: I('Max wait in ms') }, [])),

    // ---- HTTP (local bridge) ----
    T('http_request', 'http', 'Send an HTTP request from the local bridge (no CORS) to an IN-SCOPE host and return status, headers and a redacted body slice. The full body is cached under bodyId for http_body. Cookies from the active browser tab are attached automatically for in-scope hosts unless as:"unauth" or an explicit identity is used. Non-GET/HEAD methods require the Allow mutating HTTP setting.', obj({ url: S('Absolute in-scope http(s) URL'), method: S('HTTP method (default GET)'), headers: O('Request headers'), body: S('Request body'), as: S('Identity name (identity_save) or "unauth"'), followRedirects: B('Follow redirects inside scope (default true)'), maxBytes: I('Body slice bytes to return (default 8192)'), offset: I('Body offset'), grep: S('Optional regex to filter body lines'), timeoutMs: I('Timeout ms (default 20000)') }, ['url'])),
    T('http_batch', 'http', 'Send MANY in-scope HTTP requests in one call and receive a grouped diff instead of N bodies. Use for id sweeps, fuzzing, races. Supply requests[], or template + payloads[] with placeholder (default {{payload}}). Concurrency is capped at 10.', obj({ requests: A('Array of {url,method,headers,body} request objects', O()), template: { description: 'URL string or request object containing the placeholder', anyOf: [{ type: 'string' }, { type: 'object' }] }, payloads: A('Payload strings substituted into template', {}), placeholder: S('Placeholder token (default {{payload}})'), mode: S('Optional mode label'), concurrency: I('Parallel requests, 1-10 (default 4)'), delayMs: I('Delay between requests in ms'), as: S('Identity name or "unauth"'), followRedirects: B('Follow redirects inside scope'), snippetBytes: I('Snippet bytes per response (default 240)'), timeoutMs: I('Per-request timeout ms') }, [])),
    T('authz_matrix', 'http', 'Replay ONE in-scope request as several identities and diff the answers (core IDOR/BOLA test). identities[] may contain saved identity names, "unauth", or inline {name, headers, cookie}. Returns status/length/hash per identity and which rows differ from the baseline.', obj({ url: S('Absolute in-scope URL'), method: S('HTTP method (default GET)'), headers: O('Base headers'), body: S('Request body'), identities: A('Identity names, "unauth", or inline {name,headers,cookie} objects', {}), followRedirects: B('Follow redirects'), timeoutMs: I('Timeout ms') }, ['url', 'identities'])),
    T('http_body', 'http', 'Read or grep through an HTTP response already fetched by http_request/http_batch (full body cached ~30 min under bodyId).', obj({ bodyId: S('bodyId returned by an HTTP tool'), grep: S('Optional regex to filter lines'), grepFlags: S('Regex flags (i,m,s)'), offset: I('Byte offset'), maxBytes: I('Max bytes to return (default 12000)') }, ['bodyId'])),
    T('js', 'http', 'Read-only client-side analysis of the target page own JavaScript: action "urls" lists script URLs; action "chunks" fetches and chunks scripts; action "grep" searches cached chunks by pattern; action "chunk" returns one chunk.', obj({ action: ENUM(['urls', 'chunks', 'grep', 'chunk'], 'Action'), url: S('Optional script URL filter'), entries: A('Optional script URLs to load'), maxChunks: I('Max chunks'), chunk: S('Chunk id'), pattern: S('Regex pattern'), flags: S('Regex flags'), offset: I('Chunk offset'), maxBytes: I('Max bytes') }, ['action'])),

    // ---- HUNT / PIPELINE (local durable state) ----
    T('hunt_start', 'hunt', 'Start a durable hunt loop for the current target and return prior findings so already-filed or tested items are skipped.', obj({ goal: S('Hunt goal'), rounds: I('Max rounds'), hours: N('Time budget hours') }, [])),
    T('hunt_done', 'hunt', 'End the hunt loop. Refused unless report_finding recorded a confirmed finding during this hunt.', obj({ summary: S('Closure summary'), goalMet: B('Whether the goal was met'), closure: A('Closure notes', {}) }, [])),
    T('hunt_blocked', 'hunt', 'Record a concrete blocker for a target with what was tried and what remains untried, instead of just giving up.', obj({ target: S('Blocked target or surface'), constraint: S('What blocks progress'), tried: A('What was tried', {}), untried: A('What is still untried', {}), leadId: S('Optional finding/lead id') }, ['target', 'constraint', 'tried'])),
    T('report_finding', 'hunt', 'Record ONE confirmed finding durably (deduped). Call the moment a finding passes the skeptic gate. repro = {steps:[...]} with http and browser steps for replay_finding.', obj({ title: S('Finding title'), severity: ENUM(['critical', 'high', 'medium', 'low', 'info'], 'Severity'), endpoint: S('METHOD URL or endpoint'), impact: S('Concrete impact'), poc: S('Short proof description'), repro: O('Reproduction steps: {steps:[{type:"http",url,method,headers,body,as} | {type:"browser",op,...}]}'), cvss: S('CVSS 3.1 vector'), score: N('Optional CVSS score'), remediation: S('Fix'), confidence: S('confirmed or likely'), bodyId: S('Proof bodyId from http_request/http_batch') }, ['title', 'severity', 'endpoint', 'impact'])),
    T('replay_finding', 'hunt', 'Reproducibility gate: statically inspect and execute the recorded repro (http and browser steps), re-run it, and report per-step pass/fail plus reportDiff defects.', obj({ id: S('Finding id'), as: S('Identity override'), ablate: B('Optional ablation attempt'), idempotence: B('Require re-run (default true)'), allowThirdPartyWrites: B('Allow writes not matching owned identities') }, ['id'])),
    T('program_policy_get', 'hunt', 'Get the saved program policy for the current host (scope, exclusions, non-qualifying classes, known issues, notes).', obj({}, [])),
    T('program_policy_save', 'hunt', 'Save the program policy for the current host, copied verbatim from the program page.', obj({ programUrl: S('Program page URL'), platform: S('Platform name'), inScope: A('In-scope assets', {}), outOfScope: A('Out-of-scope assets', {}), excludedClasses: A('Excluded / non-qualifying classes', {}), knownIssues: A('Known issues', {}), notes: S('Notes'), domains: A('Scope domains', {}) }, [])),
    T('triage_calibration', 'hunt', 'Summarize past triage verdicts and reasons recorded for this host.', obj({}, [])),
    T('list_findings', 'hunt', 'List durable findings recorded for this host, optionally filtered by severity or status.', obj({ severity: S('Filter severity'), status: S('Filter status') }, [])),
    T('triage_finding', 'hunt', 'Record an adversarial triage verdict on a recorded finding.', obj({ id: S('Finding id'), verdict: S('Verdict (valid, invalid, duplicate, informational, out_of_scope, needs_info)'), reason: S('Reason'), bodyId: S('Optional proof bodyId'), browserProof: S('Optional browser proof note') }, ['id', 'verdict', 'reason'])),
    T('save_report_draft', 'hunt', 'Attach a written report draft to a finding. Requires a triage verdict of valid/confirmed.', obj({ id: S('Finding id'), report: S('Report text (English, ASCII)'), platform: S('Platform name'), draftUrl: S('Draft URL'), savedOnPlatform: B('Whether saved to the platform draft'), note: S('Note') }, ['id', 'report', 'savedOnPlatform'])),
    T('attach_evidence', 'hunt', 'Attach the replay evidence stored for a finding. In standalone oub Cookie evidence is attached to the local finding record.', obj({ id: S('Finding id'), selector: S('Optional platform file input selector') }, ['id'])),
    T('findings_outstanding', 'hunt', 'What the pipeline still owes on this host: findings not yet replayed, triaged, drafted, or evidenced.', obj({}, [])),
    T('account_list', 'state', 'List test accounts saved for this host (emails/usernames/roles; passwords stay local and are never returned).', obj({}, [])),
    T('account_save', 'state', 'Record a test account created or given for this host so it is reused. Credentials stay in local extension storage.', obj({ email: S('Account email'), username: S('Username'), password: S('Password (stored locally only)'), secret: S('TOTP secret / recovery note (stored locally only)'), role: S('Role'), program: S('Program'), note: S('Note') }, [])),
    T('account_forget', 'state', 'Mark a recorded test account inactive by id, email or username.', obj({ id: S('Account id'), email: S('Email'), username: S('Username') }, [])),
    T('identity_save', 'state', 'Save the active in-scope tab session (cookies and auth headers, or explicit headers/cookie) as a named identity for http_request, http_batch and authz_matrix. Secret values stay on the local machine.', obj({ name: S('Identity name'), headers: O('Extra headers (e.g. Authorization)'), cookie: S('Explicit Cookie header string'), capture: B('Capture cookies/auth from the active tab (default true)'), url: S('Tab URL if not active'), note: S('Note') }, ['name'])),
    T('identity_list', 'state', 'List saved identities for this host (names, header names, cookie count, age). Values are not returned.', obj({}, [])),
    T('identity_forget', 'state', 'Delete a saved identity by name.', obj({ name: S('Identity name') }, ['name'])),
    T('owned_identity_save', 'state', 'Declare an identifier that belongs to us (test account id, email, device id, order id) so state-changing replays are checked against it.', obj({ value: S('Identifier value'), kind: S('Kind of identifier'), note: S('Note') }, ['value'])),
    T('owned_identity_list', 'state', 'List identifiers declared as ours for this host.', obj({}, [])),
    T('owned_identity_forget', 'state', 'Remove an identifier from the owned list.', obj({ value: S('Identifier value') }, ['value'])),
    T('get_cookies', 'browser', 'List cookies for the current page or a given in-scope URL. Values are masked (names/flags only). http_request attaches real cookies from the local jar automatically.', obj({ url: S('Optional in-scope URL') }, [])),
    T('get_storage', 'browser', 'Read localStorage and sessionStorage of the active in-scope page (token-like values redacted).', obj({}, [])),
    T('run_js', 'browser', 'Run JavaScript in the active in-scope page via CDP and return the last expression value (redacted). Requires the Allow AI run_js setting.', obj({ code: S('JavaScript expression/body') }, ['code'])),
    T('network_start', 'browser', 'Start recording network traffic for the active in-scope tab (via CDP Network domain).', obj({}, [])),
    T('network_stop', 'browser', 'Stop recording network traffic for the active tab and release the debugger.', obj({}, [])),
    T('get_requests', 'browser', 'List captured requests since network_start with optional filters. Headers are redacted. bodyChars fetches response bodies for a few requests.', obj({ urlContains: S('Substring of URL'), method: S('HTTP method filter'), status: I('Status code filter'), type: S('Resource type filter'), includeAssets: B('Include images/fonts/css (default false)'), headers: B('Include redacted headers'), bodyChars: I('Response body chars to fetch (0 = none)'), limit: I('Max rows (default 40)'), clear: B('Clear the capture buffer after reading') }, [])),
    T('notify', 'state', 'Record a local notification for the user (shown in the panel feed). No external channels are contacted in zero-telemetry mode.', obj({ message: S('Notification text'), title: S('Optional title') }, ['message'])),
    T('save_skill', 'state', 'Save a reusable local skill / playbook note under a name, stored locally.', obj({ name: S('Skill name'), description: S('When to use it'), body: S('Procedure / steps') }, ['name', 'description', 'body'])),
    T('start_watch', 'state', 'Set continuous monitoring mode flag for the current host.', obj({ description: S('What to watch') }, ['description'])),
    T('stop_watch', 'state', 'Clear continuous monitoring mode flag.', obj({}, [])),
    T('mark_handled', 'state', 'Mark an item key as handled so it is not re-engaged.', obj({ key: S('Unique item key') }, ['key'])),
    T('ask_user', 'state', 'Ask the human a question in the side panel and wait for their reply (up to 120s). Use when genuinely blocked on human input.', obj({ question: S('Question for the user'), kind: S('Optional hint: captcha, login, 2fa, approval, other') }, ['question'])),
    T('map_read', 'state', 'Read the local knowledge map for the current host (tiers: core, endpoints, notes).', obj({ tier: S('Tier (core, endpoints, notes)') }, [])),
    T('map_write', 'state', 'Merge a patch into the local knowledge map tier for the current host.', obj({ tier: S('Tier'), patch: O('Object to merge') }, ['patch'])),
    T('oob_start', 'oob', 'Mint a fresh local out-of-band collector URL (loopback token) to detect blind SSRF / callbacks that can reach this machine.', obj({}, [])),
    T('oob_check', 'oob', 'Read hits collected by an oob_start token (pass token or full URL).', obj({ token: S('Collector token'), url: S('Collector URL') }, [])),
    T('recon', 'oob', 'Passive local recon with optional external tools (subfinder, waybackurls) if installed. No scanner is run automatically.', obj({ action: ENUM(['subdomains', 'subfinder', 'urls', 'wayback', 'waybackurls', 'all'], 'Recon action'), domain: S('Domain (must be in scope)'), maxTime: I('Max seconds'), pattern: S('Optional line filter regex'), flags: S('Optional extra flags') }, ['action'])),
    T('assets_discover', 'hunt', 'Turn in-scope domains into a prioritized asset queue for the current host.', obj({ scopes: A('Scope entries to expand', {}), primary: S('Primary host') }, ['scopes'])),
    T('asset_next', 'hunt', 'Pop the next queued asset and mark it hunting.', obj({ primary: S('Primary host') }, [])),
    T('asset_done', 'hunt', 'Record the outcome for a hunted asset.', obj({ host: S('Asset host'), status: S('hunted or skipped'), findings: I('Finding count'), note: S('Note'), closure: A('Closure notes', {}), primary: S('Primary host') }, ['host'])),
    T('assets_list', 'hunt', 'Show the asset queue counts and top queued hosts (pass state:true to include the full queue).', obj({ primary: S('Primary host'), state: B('Include queue items') }, [])),
  ];

  const BY_NAME = {};
  for (const t of tools) BY_NAME[t.name] = t;

  function list() { return tools; }
  function get(name) { return BY_NAME[String(name || '')] || null; }
  function names() { return tools.map((t) => t.name); }

  return { VERSION: '2.3.0', tools, BY_NAME, list, get, names };
});
