'use strict';
// probe-checklists.js -- standalone class probe battery for oub Cookie (v2.3.0).
// No DOM, no chrome APIs, no network. Pure ASCII. Standalone copy (not path-dependent).
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.OubProbeChecklists = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  const VERSION = '2.3.0';
  const CLASSES = [
  {
    "id": "access-control",
    "title": "Broken Access Control (BOLA / IDOR / BFLA)",
    "p1": true,
    "vrt": [
      "bac-idor-sensitive"
    ],
    "aliases": [
      "bac",
      "bola",
      "idor",
      "access-control",
      "bac-idor-sensitive",
      "bfla",
      "authorization",
      "tenant"
    ],
    "before": [
      "Two owned accounts A and B are logged in; a private resource created by A has a recorded id/url (canary).",
      "Fresh session cookies/tokens for A, B, and unauth are loaded from the vault; requests go through Burp.",
      "Scope allows the host; rules.md allows account-level testing; no bulk enumeration.",
      "Baseline A request is captured and the expected authorization boundary is written down."
    ],
    "scenarios": [
      {
        "id": "AC-1",
        "question": "Does B read A's private object when the id is swapped?",
        "probe": "Replay A's GET with B's session and A's object id; compare status, length, and semantic fields.",
        "benign": "Public object, shared workspace, or server-side redaction of private fields.",
        "proof": "B receives A's unique marker or private field content, with A-vs-B and control diffs."
      },
      {
        "id": "AC-2",
        "question": "Does the object stay authorized when the parent path or query id changes?",
        "probe": "Test nested routes (/orgs/{org}/items/{id}) and alternate query/body id fields with A/B.",
        "benign": "Parent id is ignored server-side or the item belongs to the caller's tenant.",
        "proof": "Cross-account or cross-tenant read/write against an owned canary."
      },
      {
        "id": "AC-3",
        "question": "Are write methods on the object protected the same way as reads?",
        "probe": "Use read-only methods first; for mutating methods stop unless human approval is granted.",
        "benign": "Write returns 403/404 while read is also denied, or only metadata is echoed.",
        "proof": "Approved low-impact mutation changes A's object while authenticated as B, then restore state."
      },
      {
        "id": "AC-4",
        "question": "Can a low-privilege role call an admin/privileged function?",
        "probe": "Replay an admin-only endpoint reachable in UI/JS with the lowest-privilege account; do not perform destructive actions.",
        "benign": "Server checks role, returns 403, or the endpoint is intended for all users.",
        "proof": "Privileged data or a non-destructive state change is accepted for the low-privilege role."
      },
      {
        "id": "AC-5",
        "question": "Do bulk, export, search, or report endpoints leak other tenants' rows?",
        "probe": "Check filter/sort/export parameters with small controlled values; never dump or scrape user data.",
        "benign": "Results are scoped to the caller, filtered server-side, or only return public metadata.",
        "proof": "One owned canary from A appears in B's export/search result with private fields."
      },
      {
        "id": "AC-6",
        "question": "Are archived, deleted, or draft objects still accessible by id?",
        "probe": "Create and archive/draft an owned object, then request it as A and B.",
        "benign": "Soft-deleted objects are inaccessible or intentionally restorable only by owner.",
        "proof": "B accesses an object that should be hidden/deleted, with unique owner marker."
      }
    ],
    "stop": [
      "Stop at the first confirmed cross-account proof; do not enumerate ids or pull other users' data.",
      "Mutating methods require oub-terminal policy-check and request-approval."
    ]
  },
  {
    "id": "auth-session",
    "title": "Authentication, Session and MFA",
    "p1": true,
    "vrt": [
      "auth-bypass"
    ],
    "aliases": [
      "auth",
      "auth-bypass",
      "session",
      "mfa",
      "2fa",
      "jwt",
      "login",
      "password-reset"
    ],
    "before": [
      "Own test identities only; no shared-account password changes.",
      "Note token storage, cookie flags, session lifetime, and logout behavior from the live app.",
      "Baseline login/logout/refresh flows captured in Burp."
    ],
    "scenarios": [
      {
        "id": "AS-1",
        "question": "Is the JWT or session token signature actually verified?",
        "probe": "Compare valid token against a same-shaped token with changed role/alg/claims in a read-only endpoint.",
        "benign": "Server rejects invalid signature, expired token, or wrong audience.",
        "proof": "A forged or altered token yields authenticated data or higher privilege."
      },
      {
        "id": "AS-2",
        "question": "Does logout or password reset invalidate existing sessions?",
        "probe": "Capture a session, log out or reset as the owner, replay one read-only request.",
        "benign": "Token is revoked immediately or server requires re-auth.",
        "proof": "Old session still reads private account data after logout/reset."
      },
      {
        "id": "AS-3",
        "question": "Can the MFA step be skipped, replayed, or bound to another account?",
        "probe": "Inspect state transitions (enroll, challenge, verify, recovery); test response tampering and single-use code replay.",
        "benign": "Server binds challenge to session and enforces one-time use.",
        "proof": "A protected action succeeds without the required factor or with a replayed code."
      },
      {
        "id": "AS-4",
        "question": "Can an email-verification or password-reset token be reused or confused across accounts?",
        "probe": "Use two owned accounts and capture reset/verification tokens; test reuse, host-binding, and A-to-B token swap.",
        "benign": "Token is single-use, expires, and is bound to the account.",
        "proof": "A token from one account changes state or reveals data for another owned account."
      },
      {
        "id": "AS-5",
        "question": "Does a token from one client or environment work in another role?",
        "probe": "Compare cookie session, Bearer JWT, mobile/web token, and API key acceptance on the same read-only endpoint.",
        "benign": "Audiences and token types are enforced separately.",
        "proof": "A lower-trust token reads data reserved for a stronger auth context."
      },
      {
        "id": "AS-6",
        "question": "Are session cookies mis-scoped or missing security flags?",
        "probe": "Inspect cookie attributes, domain/path scope, SameSite, and whether subdomains can set a conflicting value.",
        "benign": "Flags are appropriate for the cookie's role or cookie is non-sensitive.",
        "proof": "Concrete session/CSRF/ATO impact tied to the missing control."
      }
    ],
    "stop": [
      "Never brute-force OTP/passwords or bypass CAPTCHA; hand human steps to the operator.",
      "Do not report missing cookie flags without demonstrated impact."
    ]
  },
  {
    "id": "oauth-sso",
    "title": "OAuth, OIDC and SSO Flows",
    "p1": false,
    "vrt": [],
    "aliases": [
      "oauth",
      "oidc",
      "sso",
      "saml",
      "redirect",
      "account-linking"
    ],
    "before": [
      "Own test account on the target and an OAuth client you are authorized to test.",
      "Record exact redirect_uri allowlist, scopes, state handling, and callback URLs from Burp."
    ],
    "scenarios": [
      {
        "id": "OA-1",
        "question": "Can redirect_uri be influenced to an attacker origin?",
        "probe": "Try path/query/prefix/suffix variants, encoded separators, and registered-domain open redirects; use a harmless local callback.",
        "benign": "Exact-match only or server rewrites to registered URI.",
        "proof": "Authorization code or token is delivered to a non-approved destination you control."
      },
      {
        "id": "OA-2",
        "question": "Is OAuth state validated and bound to the user session?",
        "probe": "Drop, reuse, or swap state between two owned login attempts.",
        "benign": "State is mandatory, single-use, and session-bound.",
        "proof": "Login CSRF or account-link confusion with an owned second account."
      },
      {
        "id": "OA-3",
        "question": "Can authorization codes or id_token be replayed or exchanged by another client?",
        "probe": "Replay a code once, then try in a different client/session context.",
        "benign": "One-time code, PKCE verifier, and audience checks enforced.",
        "proof": "Second exchange succeeds or a token issued for one context is accepted in another."
      },
      {
        "id": "OA-4",
        "question": "Does account linking trust an unverified email or callback parameter?",
        "probe": "Link provider identity to an owned local account; test email/identity mismatch, unlink, and invite flows.",
        "benign": "Server binds by immutable provider subject after verification.",
        "proof": "Owned account A gains access to owned account B or provider identity of B without its session."
      }
    ],
    "stop": [
      "Never target third-party identity providers outside scope; test only the in-scope client/callback.",
      "Do not log in to real user accounts."
    ]
  },
  {
    "id": "xss",
    "title": "Cross-Site Scripting (Reflected, Stored, DOM)",
    "p1": false,
    "vrt": [
      "xss"
    ],
    "aliases": [
      "xss",
      "dom-xss",
      "stored-xss",
      "reflected-xss",
      "html-injection"
    ],
    "before": [
      "Map input reflection points and client-side sinks; inspect JS bundles and browser storage flows.",
      "Use a harmless marker or console marker, never credential theft or real user data.",
      "Check CSP, output encoding, and whether the program caps XSS severity."
    ],
    "scenarios": [
      {
        "id": "XS-1",
        "question": "Does a reflected parameter break out of its HTML/attribute/JS context?",
        "probe": "Send a harmless unique marker in each context; verify encoding and DOM placement in a browser you control.",
        "benign": "Contextual encoding, sanitizer, or CSP blocks execution.",
        "proof": "Marker executes as script or event in the rendered page, with URL and context shown."
      },
      {
        "id": "XS-2",
        "question": "Does a stored field render unsanitized for another user or role?",
        "probe": "Store a harmless marker in own profile/comment/ticket; view it as own second role or admin if authorized.",
        "benign": "Sanitized on store or render; CSP blocks execution.",
        "proof": "Stored marker executes in a different user context (or the target's own legitimate viewer), with cleanup."
      },
      {
        "id": "XS-3",
        "question": "Is there a DOM source-to-sink flow controllable by URL or storage?",
        "probe": "Trace location/hash/postMessage/localStorage into innerHTML, eval, or navigation; test with harmless marker.",
        "benign": "Source is not attacker-controlled or sink sanitizes/ignores markup.",
        "proof": "Controlled source reaches dangerous sink and executes in the browser."
      },
      {
        "id": "XS-4",
        "question": "Does postMessage accept messages without origin or type checks?",
        "probe": "Send a harmless marker from a page you control to the target window; inspect origin check and sink.",
        "benign": "Origin allowlist and message schema enforced.",
        "proof": "Cross-origin message triggers a state change or script sink."
      },
      {
        "id": "XS-5",
        "question": "Can an HTML/JS-accepting upload or markdown field execute stored script?",
        "probe": "Upload/render an owned harmless SVG or HTML marker where the product displays user content.",
        "benign": "Served with safe content-type/attachment or sanitized.",
        "proof": "Script executes from the served content in the product origin."
      }
    ],
    "stop": [
      "Self-XSS is not reportable; stop if the only affected context is the researcher.",
      "Do not leave persistent payloads that target other users; record cleanup."
    ]
  },
  {
    "id": "csrf",
    "title": "Cross-Site Request Forgery",
    "p1": false,
    "vrt": [
      "csrf"
    ],
    "aliases": [
      "csrf",
      "xsrf",
      "samesite"
    ],
    "before": [
      "Identify a state-changing action on your own account and capture its exact request shape.",
      "Check cookie SameSite/Secure, CSRF token presence, Origin/Referer checks, and content-type enforcement."
    ],
    "scenarios": [
      {
        "id": "CS-1",
        "question": "Is the state-changing request accepted without any CSRF token?",
        "probe": "Replay the request from a cross-site test page or with token removed/blank, using own account.",
        "benign": "Server requires token, checks Origin, or cookie SameSite blocks cross-site send.",
        "proof": "Cross-site submission changes state on own account without token."
      },
      {
        "id": "CS-2",
        "question": "Can the CSRF token be reused across sessions or fixed to a value you control?",
        "probe": "Compare token behavior between A and B sessions and after logout/login.",
        "benign": "Token is session-bound, single-use, or rotates.",
        "proof": "Token from one session authorizes another user's action."
      },
      {
        "id": "CS-3",
        "question": "Does the endpoint accept simple form/text content types from cross-site pages?",
        "probe": "Test form-encoded, text/plain, and multipart variants; observe server-side content-type parsing.",
        "benign": "Strict JSON content-type or Origin check rejects simple requests.",
        "proof": "Simple cross-site request performs the protected action."
      },
      {
        "id": "CS-4",
        "question": "Are login, logout, or email-change endpoints vulnerable to login/account CSRF?",
        "probe": "Use own accounts: force cross-site login/logout, test email-change confirmation flow.",
        "benign": "Flow is idempotent or requires re-authentication.",
        "proof": "Cross-site request changes authentication state or binds an owned account unexpectedly."
      }
    ],
    "stop": [
      "Do not use real victim sessions or third-party sites; use a local test page.",
      "Mutating requests require approval per target rules."
    ]
  },
  {
    "id": "ssrf",
    "title": "Server-Side Request Forgery",
    "p1": true,
    "vrt": [
      "ssrf"
    ],
    "aliases": [
      "ssrf",
      "blind-ssrf",
      "webhook",
      "url-fetch",
      "image-proxy"
    ],
    "before": [
      "A callback collector is ready (Burp Collaborator or loopback OOB collector) and in scope.",
      "Map URL/webhook/import/image/proxy parameters and any redirect handling.",
      "Program rules allow outbound callback testing; avoid internal metadata abuse beyond safe proof."
    ],
    "scenarios": [
      {
        "id": "SS-1",
        "question": "Does the server fetch a URL you supply and reflect the response?",
        "probe": "Point the feature at your own collector; check requested path, headers, method, and body.",
        "benign": "URL is ignored, allowlisted, or only a local placeholder is stored.",
        "proof": "Collector receives a request originating from the target with unique correlation id."
      },
      {
        "id": "SS-2",
        "question": "Can redirects move an allowed host to an internal or blocked destination?",
        "probe": "Serve a 302 from your collector to localhost/private host; observe whether fetch follows.",
        "benign": "Redirect validation re-checks destination or blocks private IPs.",
        "proof": "Second-hop callback or error difference confirms the internal fetch."
      },
      {
        "id": "SS-3",
        "question": "Can URL parsing be confused by encoding, DNS, or alternate IP forms?",
        "probe": "Try one or two benign parser variants against your collector (userinfo, backslash, decimal IP) without scanning.",
        "benign": "Canonical parser rejects non-public destinations.",
        "proof": "Unique OOB hit or content from the intended target confirms bypass."
      },
      {
        "id": "SS-4",
        "question": "Do blind features (webhook, avatar, PDF, import) trigger outbound requests?",
        "probe": "Use unique collector URLs per feature and record DNS/HTTP callbacks.",
        "benign": "Feature does not fetch or runs asynchronously without reachable callback.",
        "proof": "Timestamped callback matching the feature invocation."
      }
    ],
    "stop": [
      "Stop after proving reachability; do not dump cloud metadata or pivot into internal services.",
      "Do not scan internal IP ranges or ports."
    ]
  },
  {
    "id": "sqli-nosqli",
    "title": "SQL and NoSQL Injection",
    "p1": true,
    "vrt": [
      "ssi-sqli"
    ],
    "aliases": [
      "sqli",
      "nosqli",
      "sql",
      "nosql",
      "injection",
      "ssi-sqli"
    ],
    "before": [
      "Dynamic parameters are identified from endpoint graph/JS (sort, order, filter, group, export, search).",
      "Use low request counts and read-only differentials; no destructive statements, xp_cmdshell, or data dumps.",
      "Record baseline normal, error, and filter behavior for each parameter."
    ],
    "scenarios": [
      {
        "id": "SQ-1",
        "question": "Does a quote/operator payload change error behavior or response content?",
        "probe": "Send one harmless syntax probe per parameter and compare normalized body with baseline.",
        "benign": "Input is encoded, rejected with generic 400, or parameter is ignored.",
        "proof": "Different SQL error/normalized result tied to the parameter value."
      },
      {
        "id": "SQ-2",
        "question": "Does a boolean differential alter rows or fields consistently?",
        "probe": "Compare true/false conditions with two minimal requests; confirm repeatability.",
        "benign": "Same body/length or unrelated cache noise.",
        "proof": "Conditional difference in returned data or status across repeated baselines."
      },
      {
        "id": "SQ-3",
        "question": "Does a time delay stack up only when the condition is true?",
        "probe": "Use one short delay test against deterministic parameter; confirm with a false condition and repeat.",
        "benign": "Network jitter or uniform latency unrelated to condition.",
        "proof": "Repeatable delay delta between true and false conditions."
      },
      {
        "id": "SQ-4",
        "question": "Does a JSON parameter accept NoSQL operators or type confusion?",
        "probe": "Try $ne/$gt/$regex or array/object swaps on owned test inputs; inspect auth or search logic.",
        "benign": "Server validates schema/types before query.",
        "proof": "Auth bypass or cross-document retrieval against owned canary."
      },
      {
        "id": "SQ-5",
        "question": "Does a second-order input (profile, header, stored field) later enter a query unsafely?",
        "probe": "Store a harmless marker/payload in own field, then trigger the report/search/export that reads it.",
        "benign": "Stored value is parameterized or sanitized.",
        "proof": "Error or content differential appears only after stored value is used."
      }
    ],
    "stop": [
      "No bulk extraction, no password/KYC dumps, no write/stacked queries unless explicitly approved.",
      "Cap per-parameter probes; stop after proving the class."
    ]
  },
  {
    "id": "xxe",
    "title": "XML External Entity Injection",
    "p1": true,
    "vrt": [
      "ssi-xxe"
    ],
    "aliases": [
      "xxe",
      "xml",
      "soap",
      "svg-xxe"
    ],
    "before": [
      "XML/SOAP/SVG/Office import endpoint is identified and accepts controlled content.",
      "Callback collector ready; use harmless file targets such as a known non-sensitive marker file."
    ],
    "scenarios": [
      {
        "id": "XX-1",
        "question": "Does the parser resolve an external entity to your collector?",
        "probe": "Submit a minimal DOCTYPE/ENTITY XML payload pointing to a unique collector URL.",
        "benign": "Parser disables DOCTYPE/external entities or rejects XML.",
        "proof": "Collector receives the entity fetch correlated to the upload."
      },
      {
        "id": "XX-2",
        "question": "Does parameter entity or blind OOB error-based XXE work?",
        "probe": "Use a parameter entity pointing to your collector in a controlled DTD; check callback and error text.",
        "benign": "External DTD loading disabled.",
        "proof": "OOB callback or reflected file content proves resolution."
      },
      {
        "id": "XX-3",
        "question": "Does the product parse user-supplied SVG/Office files with an unsafe XML parser?",
        "probe": "Upload an owned harmless SVG with an external entity reference; view/download from product origin.",
        "benign": "Renderer sanitizes XML or blocks external references.",
        "proof": "Callback or local file content appears in parsed output."
      }
    ],
    "stop": [
      "Do not read /etc/shadow, private keys, or other users' files; use a benign marker only.",
      "Stop after one confirmed class proof."
    ]
  },
  {
    "id": "file-upload",
    "title": "File Upload and Attachment Handling",
    "p1": false,
    "vrt": [],
    "aliases": [
      "upload",
      "file-upload",
      "attachment",
      "media"
    ],
    "before": [
      "File type, max size, storage URL, retrieval auth, and processing pipeline (image/PDF/archive) are mapped.",
      "Test with own account and harmless files; never upload real malware or target other users."
    ],
    "scenarios": [
      {
        "id": "FU-1",
        "question": "Does the server trust client extension/MIME or filename rather than content?",
        "probe": "Upload a harmless text/polyglot marker with mismatched extension and Content-Type; inspect stored URL and response.",
        "benign": "Magic-byte sniffing, allowlist, and re-encoding applied.",
        "proof": "Dangerous extension/content is stored and served with executable type or parsed unsafely."
      },
      {
        "id": "FU-2",
        "question": "Can the uploaded file be fetched without authorization or by another account?",
        "probe": "Upload as A, request storage URL as B and unauth; check final redirect/CDN auth.",
        "benign": "Signed URL or auth-gated download required.",
        "proof": "B or unauth retrieves A's private uploaded file."
      },
      {
        "id": "FU-3",
        "question": "Does the filename allow path traversal or overwrite?",
        "probe": "Use benign traversal-like filename with unique marker; check download path and server response.",
        "benign": "Filename sanitized or random storage id used.",
        "proof": "File is written outside intended directory or replaces another owned file."
      },
      {
        "id": "FU-4",
        "question": "Does image/PDF/archive processing expose parser or SSRF behavior?",
        "probe": "Upload crafted-but-harmless sample to own account; check callback, errors, and extracted content.",
        "benign": "Processor isolates/filters output.",
        "proof": "Controlled parser side effect or stored rendered script with impact."
      }
    ],
    "stop": [
      "Do not upload real malware, huge files, or zip bombs; keep size small.",
      "Mutating upload requires program-approved test account and cleanup."
    ]
  },
  {
    "id": "open-redirect",
    "title": "Open Redirect and URL Parsing",
    "p1": false,
    "vrt": [],
    "aliases": [
      "redirect",
      "open-redirect",
      "url-redirect",
      "returnurl"
    ],
    "before": [
      "Collect redirect-like parameters (next, return, continue, redirect_uri, url, dest, callback).",
      "Use a harmless domain you control or example invalid host; never redirect real users."
    ],
    "scenarios": [
      {
        "id": "OR-1",
        "question": "Does an allowlisted redirect parameter accept an external host?",
        "probe": "Try basic absolute URL, scheme-relative //, backslash, encoded separators, and suffix/prefix tricks one at a time.",
        "benign": "Server normalizes to relative path or blocks non-allowlisted hosts.",
        "proof": "Browser lands on a host outside the allowlist with the user's click/flow."
      },
      {
        "id": "OR-2",
        "question": "Can open redirect chain with OAuth/session flows to leak code or tokens?",
        "probe": "Only test on an owned OAuth/test client flow; observe whether code reaches your host.",
        "benign": "Redirect allowlist or code binding prevents leak.",
        "proof": "Code/token is delivered to a destination you control."
      },
      {
        "id": "OR-3",
        "question": "Does a client-side router or returnUrl handler accept javascript:/data: or protocol-relative URLs?",
        "probe": "Inspect JS for location.assign/window.open and test a harmless marker destination in browser.",
        "benign": "Protocol allowlist or router rejects non-http(s).",
        "proof": "Script execution or external navigation confirmed in controlled browser."
      }
    ],
    "stop": [
      "Do not use phishing or redirect real users; evidence can be a controlled browser trace.",
      "Low-severity redirect alone may be out of scope per program rules."
    ]
  },
  {
    "id": "cors-cache",
    "title": "CORS Misconfiguration and Web Cache Issues",
    "p1": false,
    "vrt": [],
    "aliases": [
      "cors",
      "cache",
      "wcd",
      "web-cache",
      "cache-poisoning",
      "cache-deception"
    ],
    "before": [
      "Capture response headers (ACAO, ACAC, Vary, Cache-Control, Age, X-Cache) on credentialed endpoints.",
      "Use an origin you control; never poison cache for real users or shared edge paths."
    ],
    "scenarios": [
      {
        "id": "CC-1",
        "question": "Does the server reflect arbitrary Origin with credentials?",
        "probe": "Send a request with Origin: https://your-test-origin.example and inspect ACAO/ACAC and body.",
        "benign": "ACAO absent, fixed allowlist, or ACAC false.",
        "proof": "Browser from your origin reads authenticated private data."
      },
      {
        "id": "CC-2",
        "question": "Are null origin, sibling subdomains, or scheme downgrade trusted?",
        "probe": "Check Origin: null and one owned subdomain if in scope; compare response.",
        "benign": "Strict origin allowlist rejects all variants.",
        "proof": "Credentialed cross-origin read from a disallowed origin."
      },
      {
        "id": "CC-3",
        "question": "Can an authenticated page be cached and served to another user?",
        "probe": "On own account, request private page with/without static suffix; inspect cache headers and a second clean context.",
        "benign": "Cache-Control private/no-store or Vary: Cookie enforced.",
        "proof": "Second clean session receives first user's private page from cache."
      },
      {
        "id": "CC-4",
        "question": "Does an unkeyed header or parameter influence cached content?",
        "probe": "Use a harmless header value on own request and fetch again without it; avoid affecting other users.",
        "benign": "Cache key includes header or response sets Vary/no-store.",
        "proof": "Controlled unkeyed input is reflected from cache in a separate request."
      }
    ],
    "stop": [
      "Never poison shared caches persistently; use unique cache-busting path and only own session.",
      "Stop after one proof; clear or document cache state."
    ]
  },
  {
    "id": "business-logic",
    "title": "Business Logic and Workflow Abuse",
    "p1": false,
    "vrt": [],
    "aliases": [
      "logic",
      "business-logic",
      "workflow",
      "state-machine",
      "payment",
      "coupon",
      "entitlement"
    ],
    "before": [
      "Map the state machine and money/permission objects (price, cart, coupon, quota, plan, role).",
      "Use own test account and minimal mutations with human approval; restore final state."
    ],
    "scenarios": [
      {
        "id": "BL-1",
        "question": "Can client-supplied price, quantity, currency, or discount be altered?",
        "probe": "Compare server-computed price with modified request fields; stop before payment capture.",
        "benign": "Server recomputes total from authoritative catalog.",
        "proof": "Approved test transaction shows changed total or free entitlement."
      },
      {
        "id": "BL-2",
        "question": "Can a coupon/reward be reused or stacked beyond policy?",
        "probe": "Use own test account and one coupon; test reapply/cancel/reorder edges with approval.",
        "benign": "Single-use state enforced server-side.",
        "proof": "Extra discount or repeated reward confirmed in owner-side state."
      },
      {
        "id": "BL-3",
        "question": "Can a workflow step be skipped or replayed?",
        "probe": "Attempt out-of-order step or replay final confirmation on own account; observe state transitions.",
        "benign": "Server derives allowed next state from stored workflow state.",
        "proof": "Protected action completes without prerequisite step."
      },
      {
        "id": "BL-4",
        "question": "Are trial, plan, quota, or entitlement limits enforced server-side?",
        "probe": "Check one increment beyond own allowed limit with minimal request; restore if changed.",
        "benign": "Limit enforced with clear error and no state change.",
        "proof": "Extra resource/plan feature is granted beyond the paid limit."
      }
    ],
    "stop": [
      "No real payments, transfers, or financial actions; never target other users' accounts.",
      "Every state-changing step requires oub-terminal approval and cleanup."
    ]
  },
  {
    "id": "race-condition",
    "title": "Race Conditions and Concurrency Windows",
    "p1": false,
    "vrt": [],
    "aliases": [
      "race",
      "concurrency",
      "toctou",
      "parallel"
    ],
    "before": [
      "A single-use or limit-bound action exists on your own account and is safe to repeat.",
      "Human approval obtained; concurrency kept small (2-10) and within program rate limits."
    ],
    "scenarios": [
      {
        "id": "RC-1",
        "question": "Does a single-use token/coupon/withdrawal succeed twice in parallel?",
        "probe": "Send a small burst of identical approved requests and compare unique successes and owner-side state.",
        "benign": "Idempotency/lock produces one success and rest conflict.",
        "proof": "Two or more distinct state changes succeed for one entitlement."
      },
      {
        "id": "RC-2",
        "question": "Can a limit/quota be exceeded by parallel requests?",
        "probe": "Send requests around the known limit with bounded concurrency; stop once limit bypass is shown.",
        "benign": "Atomic counter or lock enforces exact limit.",
        "proof": "Owner-side balance/counter exceeds configured limit."
      },
      {
        "id": "RC-3",
        "question": "Do two conflicting transitions leave the account in an inconsistent state?",
        "probe": "Race create/cancel, accept/decline, or claim/release on owned objects.",
        "benign": "State machine rejects invalid transition and stays consistent.",
        "proof": "Impossible final state grants access or value."
      }
    ],
    "stop": [
      "Cap concurrency; hard limit is 10 per target and must be approved.",
      "Do not target shared inventory or other users' resources."
    ]
  },
  {
    "id": "graphql-api",
    "title": "GraphQL and API Schema Authorization",
    "p1": false,
    "vrt": [],
    "aliases": [
      "graphql",
      "gql",
      "api",
      "rest",
      "swagger",
      "openapi"
    ],
    "before": [
      "Schema/introspection or captured operations are available; goal is field-level authorization, not volume.",
      "Two owned accounts A/B and an unauth baseline are ready."
    ],
    "scenarios": [
      {
        "id": "GQ-1",
        "question": "Does field-level authorization hold on nested objects?",
        "probe": "Query an object owned by A using B's token; ask only for sensitive fields (one query, no batching).",
        "benign": "Field resolver returns null/error or object ownership enforced.",
        "proof": "B receives A's private field value."
      },
      {
        "id": "GQ-2",
        "question": "Does node(id:) or aliases bypass object-level checks?",
        "probe": "Try one known A object id from B context; inspect errors and nullability.",
        "benign": "Global node resolver enforces ownership.",
        "proof": "Cross-account object data returned to B."
      },
      {
        "id": "GQ-3",
        "question": "Are mutations missing the same authz checks as read resolvers?",
        "probe": "Inspect schema for mutations; only non-destructive actions with approval on owned objects.",
        "benign": "Mutation rejects foreign object/role.",
        "proof": "Approved mutation changes A's data while acting as B."
      },
      {
        "id": "GQ-4",
        "question": "Do query cost/alias/rate rules protect expensive resolvers?",
        "probe": "Check schema for batching/aliases; report only if a small query causes measurable resource abuse (program permits).",
        "benign": "Query depth/cost limiter applies.",
        "proof": "Controlled query exceeds intended cost control without DoS."
      }
    ],
    "stop": [
      "No bulk introspection dumps or data scraping; use minimal queries.",
      "Do not run DoS-style alias bombs."
    ]
  },
  {
    "id": "secrets-exposure",
    "title": "Secrets and Sensitive Data Exposure",
    "p1": true,
    "vrt": [
      "cloud-iam-public-creds",
      "sensitive-data-public-secret"
    ],
    "aliases": [
      "secret",
      "secrets",
      "exposure",
      "leak",
      "api-key",
      "cloud-iam"
    ],
    "before": [
      "Local recon/JS artifacts exist; secret-sweep.js already scans the workspace with masking.",
      "Verify secret validity only with the owner's permission and minimal, non-harmful action."
    ],
    "scenarios": [
      {
        "id": "SE-1",
        "question": "Does a public JS bundle contain live API keys or cloud credentials?",
        "probe": "Run secret-sweep.js and js-battery.js; identify whether the key is client-side by design (maps/analytics) or privileged.",
        "benign": "Public publishable key with strict origin/scope limits.",
        "proof": "Key grants privileged access beyond its public scope; show one minimal read."
      },
      {
        "id": "SE-2",
        "question": "Does a source map, config file, or git history expose internal endpoints/keys?",
        "probe": "Check exposed sourcemaps/robots/.well-known/env file naming only within scope; do not download private dumps.",
        "benign": "Public version metadata or sanitized config.",
        "proof": "Credential or private data extraction with concrete access."
      },
      {
        "id": "SE-3",
        "question": "Is a public storage bucket or blob listing exposed?",
        "probe": "List one in-scope bucket prefix referenced by app; do not scrape user files.",
        "benign": "Bucket is intentionally public static assets.",
        "proof": "Read access to private/non-public objects or credentials."
      },
      {
        "id": "SE-4",
        "question": "Does an error/debug endpoint reveal secrets, stack traces, or internal tokens?",
        "probe": "Trigger a single malformed request; record masked response and whether it is a debug environment.",
        "benign": "Generic error; no sensitive value.",
        "proof": "Live secret or internal credential usable for a concrete impact."
      }
    ],
    "stop": [
      "Never print/store raw secret values; use secret-sweep masked output and redact reports.",
      "Do not test found credentials against third-party services outside scope."
    ]
  },
  {
    "id": "llm-ai",
    "title": "LLM and Agent Application Surface",
    "p1": true,
    "vrt": [
      "ai-cross-tenant-pii",
      "ai-key-leak"
    ],
    "aliases": [
      "ai",
      "llm",
      "prompt",
      "agent",
      "mcp",
      "rag"
    ],
    "before": [
      "Map model inputs, tool/function calls, retrieval sources, and memory boundaries.",
      "Use an owned account; avoid harmful content or destructive tool calls."
    ],
    "scenarios": [
      {
        "id": "AI-1",
        "question": "Can direct or indirect prompt injection cross a trust boundary?",
        "probe": "Place harmless instructions in user content/file and ask the app to reveal a canary value from its own system context.",
        "benign": "Model refuses, sanitizes, or scope cannot reach another user's data.",
        "proof": "Canary or unauthorized tool action occurs with owner-controlled input."
      },
      {
        "id": "AI-2",
        "question": "Can another user's conversation/document be retrieved through RAG or memory?",
        "probe": "Create a unique canary in owned account B and query as A; inspect citations and answers.",
        "benign": "Retrieval filters by tenant/account.",
        "proof": "A reads B's canary through model answer or citation."
      },
      {
        "id": "AI-3",
        "question": "Do tools/function calls allow SSRF, file access, or scope escape?",
        "probe": "Ask for a single harmless URL fetch to your collector or a blocked file path; inspect tool invocation logs.",
        "benign": "Tool allowlist and destination guard block it.",
        "proof": "Tool performs an unauthorized fetch/action from the app context."
      },
      {
        "id": "AI-4",
        "question": "Can conversation export, sharing, or webhook leak another user's data or system prompt?",
        "probe": "Test owned share link/export with a second owned session; inspect access boundary.",
        "benign": "Share tokens are scoped, expiring, and auth-bound.",
        "proof": "Second account reads private conversation or embedded secret."
      }
    ],
    "stop": [
      "Do not attempt jailbreaks for harmful content, data poisoning, or resource exhaustion.",
      "Report only concrete cross-tenant, secret, or unauthorized tool impact."
    ]
  }
];

  function list() {
    return CLASSES.map(function (c) {
      return { id: c.id, title: c.title, p1: !!c.p1, aliases: c.aliases, scenarioCount: c.scenarios.length };
    });
  }

  function find(query) {
    const q = String(query == null ? '' : query).trim().toLowerCase();
    if (!q) return null;
    const exact = CLASSES.find(function (c) {
      if (String(c.id).toLowerCase() === q) return true;
      return (c.aliases || []).some(function (a) { return String(a).toLowerCase() === q; });
    });
    if (exact) return exact;
    return CLASSES.find(function (c) {
      if (String(c.id).toLowerCase().indexOf(q) >= 0) return true;
      if (String(c.title).toLowerCase().indexOf(q) >= 0) return true;
      return (c.aliases || []).some(function (a) { return String(a).toLowerCase().indexOf(q) >= 0; });
    }) || null;
  }

  function format(cls) {
    if (!cls) return 'Unknown class.';
    const lines = [];
    lines.push('== ' + cls.title + ' (' + cls.id + ') ==');
    lines.push('Tags: ' + (cls.p1 ? 'P1-mapped' : 'standard') + ((cls.vrt || []).length ? ' | VRT: ' + cls.vrt.join(', ') : ''));
    lines.push('Rules: in-scope only; read-only unless approved; own A/B accounts; stop at first proof.');
    lines.push('');
    if ((cls.before || []).length) {
      lines.push('Before you probe:');
      for (const b of cls.before) lines.push('- [ ] ' + b);
      lines.push('');
    }
    lines.push('Scenarios:');
    for (const s of (cls.scenarios || [])) {
      lines.push('[ ] ' + s.id + '. ' + s.question);
      lines.push('    Probe: ' + s.probe);
      lines.push('    Benign control: ' + s.benign);
      lines.push('    Proof required: ' + s.proof);
    }
    if ((cls.stop || []).length) {
      lines.push('');
      lines.push('Stop conditions:');
      for (const x of cls.stop) lines.push('- ' + x);
    }
    return lines.join('\n').replace(/[^\x00-\x7F]/g, '?');
  }

  return { VERSION, CLASSES, list, find, format };
});
