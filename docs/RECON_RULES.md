# Passive Recon Engine Rules & Public Documentation References

This document specifies every detection rule, filter, safety limit, and output contract implemented in `extension/recon.js` (`OubRecon`).

## Core Design Guarantees

1. **Strictly Passive**: `extension/recon.js` performs zero network requests (`fetch`, `XMLHttpRequest`, `WebSocket`, DNS, or external imports). Source maps (`sourceMappingURL`) and cloud storage buckets are reported as metadata only and are never fetched or probed.
2. **Zero Runtime Dependencies & Pure ASCII**: Implemented in standalone JavaScript with no npm runtime packages and 100% ASCII source/output.
3. **Linear O(N) Complexity**: Every scanner uses single-pass lexical scanning, literal prefix/separator anchoring, or bounded non-backtracking regular expressions (no nested quantifiers, no unbounded wildcards).
4. **Zero Raw Secrets in Default Output**: `scanSecrets` returns only 8 non-sensitive metadata fields per finding (`id`, `type`, `classification`, `prefix` capped at 4 characters, `length`, `source`, `confidence`, `encoding`). Neither raw secret values nor their Base64/URL-encoded forms are included in default output. Raw values are returned only in a separate top-level `ephemeralRawById` map when `includeEphemeralRaw: true` is explicitly passed for in-memory human-click reveal in the Side Panel.
5. **Original Patterns from Public Documentation**: All patterns are authored freshly from official public specifications and vendor documentation cited below.

---

## 1. Secret Detection Rules (`scanSecrets`)

### 1.1 Structured Provider Secrets (`classification: "secret"`)

| Rule Type | Pattern / Structural Rule | Public Documentation Reference |
| --- | --- | --- |
| `aws-access-key` | 20-character IAM/STS access key IDs prefixed `AKIA` (long-term) or `ASIA` (temporary STS) followed by 16 uppercase alphanumeric characters (`[0-9A-Z]{16}`). Excludes non-secret identifiers (`AIDA`, `AROA`) and official example keys (`AKIAIOSFODNN7EXAMPLE`). | AWS IAM User Guide -- Unique Identifiers: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-prefixes |
| `aws-secret-key` | 40-character Base64-alphabet string (`[A-Za-z0-9/+=]{40}`) requiring explicit AWS secret key context (`aws_secret_access_key`, `secretAccessKey`, or proximity to `AKIA`/`ASIA` + `secret`). Rejects 40-char pure hex (SHA-1), placeholders (`wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`), paths, identifiers, and values with Shannon entropy < 3.8. | AWS IAM User Guide -- Managing Access Keys: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html |
| `github-token` | Classic/OAuth/App/Refresh tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36..80 alphanumeric chars) and fine-grained PATs (`github_pat_` + 18..30 alphanumeric + `_` + 40..70 alphanumeric), with entropy >= 3.2/3.4 and placeholder filtering. | GitHub Docs -- About Authentication to GitHub (Token Formats): https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats |
| `stripe-secret-key` | Live secret keys (`sk_live_`), live restricted keys (`rk_live_`), and webhook signing secrets (`whsec_`) followed by 20..99 (or 24..99 for `whsec_`) alphanumeric characters with entropy >= 3.2. Publishable keys (`pk_live_`, `pk_test_`) are separated as `public-by-design`. | Stripe API Keys & Webhooks Docs: https://docs.stripe.com/keys and https://docs.stripe.com/webhooks#verify-official-libraries |
| `slack-token` | Bot (`xoxb-`), User (`xoxp-`), and App-level (`xapp-`) hyphen-delimited tokens matching Slack's documented numeric/alphanumeric segment structure, with entropy >= 3.0 on the trailing secret segment. | Slack API -- Types of Tokens: https://api.slack.com/authentication/token-types |
| `slack-webhook` | Incoming webhook URLs matching `https://hooks.slack.com/services/T.../B.../...` (and `hooks.slack-gov.com`). | Slack API -- Sending Messages Using Incoming Webhooks: https://api.slack.com/messaging/webhooks |
| `pem-private-key` | Linear `-----BEGIN ...-----` scanner matching strictly private key headers (`PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `DSA PRIVATE KEY`, `OPENSSH PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, `PGP PRIVATE KEY BLOCK`) across multiline or `\n`-escaped blocks with >= 32 Base64 body characters. Explicitly excludes `CERTIFICATE` and `PUBLIC KEY` blocks. Allows `A`-runs common in ASN.1 / OpenSSH binary headers. | RFC 7468 (Textual Encodings of PKIX, PKCS, and CMS Structures): https://www.rfc-editor.org/rfc/rfc7468 and OpenSSH PROTOCOL.key: https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.key |
| `jwt-auth` | Linear `eyJ` scanner for three Base64URL dot-separated segments (`header.payload.signature`, signature >= 16 chars, entropy >= 3.4). Decodes header/payload JSON, requires `header.alg` and at least one authentication/session claim (`sub`, `iss`, `aud`, `exp`, `iat`, `role`, `scope`, `email`, `user_id`, `uid`, `admin`, `sid`, etc.). Excludes Mapbox `pk.eyJ...` tokens and the canonical jwt.io `John Doe` example. | RFC 7519 (JSON Web Token): https://www.rfc-editor.org/rfc/rfc7519 |
| `twilio-key` | Twilio API Key SIDs (`SK` + 32 lowercase hex chars, entropy >= 3.0) and contextual 32-char lowercase hex Twilio Auth Tokens when immediately preceded by explicit Twilio auth token identifiers (`twilio_auth_token`, `twilioAuthToken`, `TWILIO_AUTH_TOKEN`). Standalone 32-hex MD5 digests are rejected. | Twilio Docs -- API Keys & Account Security: https://www.twilio.com/docs/iam/api-keys |
| `sendgrid-key` | SendGrid API keys matching `SG.<20-24 base64url>.<40-48 base64url>` with entropy >= 3.5. | Twilio SendGrid Docs -- API Keys: https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys |
| `openai-key` | Project (`sk-proj-`), service account (`sk-svcacct-`), admin (`sk-admin-`), legacy `T3BlbkFJ`-marked, and 48-char legacy `sk-` keys (excluding `sk-ant-`), with >= 2 char classes and entropy >= 3.5. | OpenAI Platform Docs -- Authentication: https://platform.openai.com/docs/api-reference/authentication |
| `anthropic-key` | Anthropic API keys matching `sk-ant-` (including `sk-ant-api03-`, `sk-ant-admin01-`) + 40..140 Base64URL chars with entropy >= 3.5. | Anthropic API Docs -- Getting Started: https://docs.anthropic.com/en/api/getting-started |
| `npm-token` | npm granular/classic access tokens matching `npm_` + 36 alphanumeric characters with entropy >= 3.3. | npm Docs -- About Access Tokens: https://docs.npmjs.com/about-access-tokens |
| `pypi-token` | PyPI Macaroon API tokens matching `pypi-AgE` + 40..250 Base64URL characters with entropy >= 3.5. | PyPI Help -- API Tokens: https://pypi.org/help/#apitoken |
| `discord-token` | Three-part dot-separated Discord bot token where segment 1 (`[MNO]...`, 24..28 chars) Base64-decodes strictly to a 17..21-digit Discord snowflake ID, segment 2 is 6 Base64URL chars, and segment 3 is 27..40 Base64URL chars with entropy >= 3.4. | Discord Developer Docs -- Reference / Authentication: https://discord.com/developers/docs/reference#authentication |
| `discord-webhook` | Discord webhook URLs (`https://[ptb.|canary.]discord[app].com/api/webhooks/<17-20 digit snowflake>/<60-72 token>`). | Discord Developer Docs -- Webhook Resource: https://discord.com/developers/docs/resources/webhook |
| `telegram-bot-token` | Telegram Bot API tokens (`<7-12 digit bot_id>:AA<32-35 base64url>`), including tokens embedded directly after `bot` in `https://api.telegram.org/bot<token>/METHOD`, with >= 2 char classes and entropy >= 3.5. | Telegram Bot API -- Authorizing Your Bot & Making Requests: https://core.telegram.org/bots/api#authorizing-your-bot |
| `db-connection-uri` | Connection URIs (`postgres://`, `postgresql://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`, `mysql://`, `mariadb://`, `amqp://`, `amqps://`) containing an explicit non-placeholder `:password@host` segment (password length >= 6, entropy >= 2.6). Passwordless DB URLs are excluded. | PostgreSQL libpq URIs: https://www.postgresql.org/docs/current/libpq-connect.html#LIBPQ-CONNSTRING-URIS; MongoDB Connection String: https://www.mongodb.com/docs/manual/reference/connection-string/; IANA Redis URI Scheme: https://www.iana.org/assignments/uri-schemes/prov/redis |
| `generic-secret` | Linear separator-anchored (`=` / `:`) assignments, header setters (`setRequestHeader`/`setHeader`/`set`/`append`), and `Authorization: Bearer <token>` values where the LHS key matches a secret-bearing name (supporting snake_case, kebab-case, and camelCase compounds) and does not match non-secret deny terms (`public`, `hash`, `digest`, `checksum`, `sha256`, `md5`, `uuid`, `url`, `placeholder`, etc.). Requires 16..200 chars, >= 2 char classes, Shannon entropy >= 3.4..3.5 (or >= 4.15 if no digits), and rejection of hashes/UUIDs/paths/identifiers/placeholders. | OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html; C. E. Shannon, "A Mathematical Theory of Communication" (1948) |

### 1.2 Public-by-Design Keys (`classification: "public-by-design"`)

These keys are intentionally embedded in client-side code per vendor documentation. They are evaluated in Stage 1 (claiming their text spans) so they are tagged `public-by-design` and never reported as secret findings.

| Rule Type | Pattern & Context | Public Documentation Reference |
| --- | --- | --- |
| `stripe-publishable-key` | `pk_live_` or `pk_test_` + 20..99 alphanumeric chars (non-placeholder). | Stripe Docs -- API Keys (Publishable Keys): https://docs.stripe.com/keys |
| `mapbox-public-token` | `pk.eyJ<base64url JSON>.<sig>` where segment 2 decodes to valid JSON. Excluded from JWT secret scanner. | Mapbox Docs -- Access Tokens Structure: https://docs.mapbox.com/help/getting-started/access-tokens/#token-structure |
| `firebase-web-api-key` | `AIza[0-9A-Za-z_-]{35}` appearing near Firebase client configuration (`firebaseConfig`, `initializeApp`, `authDomain`, `firebaseapp.com`, `storageBucket`, `messagingSenderId`, `measurementId`). | Firebase Docs -- Learn About Using and Managing API Keys for Firebase: https://firebase.google.com/docs/projects/api-keys |
| `recaptcha-site-key` | `6L[A-Za-z0-9_-]{28,64}` in reCAPTCHA / site-key context (`sitekey`, `site_key`, `data-sitekey`, `recaptcha`, `grecaptcha`, `render=`), excluding explicit secret-key assignments. Allows protobuf `AAAAA` runs. | Google reCAPTCHA Docs (v2 Display / v3): https://developers.google.com/recaptcha/docs/display and https://developers.google.com/recaptcha/docs/v3 |

### 1.3 Single-Layer Base64 Decoding Policy

- Scans contiguous Base64/Base64URL tokens of length 24..4096 outside already-claimed spans.
- Strictly single-layer: decoded payloads are scanned with Base64 decoding disabled (zero recursion).
- Skips `data:<mime>;base64,...` data URIs, SRI integrity hashes (`sha256-`, `sha384-`, `sha512-`), UUIDs, pure hex hashes, binary magic headers (PNG, JPEG, GIF, WOFF/WOFF2, PDF, ZIP, GZIP), non-ASCII binary output, and benign SVG/HTML markup.
- Strictly bounded by `maxBase64Candidates` (default 128), `maxBase64TotalBytes` (default 64 KiB), and the per-file `maxMs` deadline.
- Reference: RFC 4648 (The Base16, Base32, and Base64 Data Encodings): https://www.rfc-editor.org/rfc/rfc4648

### 1.4 Decoy Filtering

- **Hashes & Digests**: Pure hex strings of exact MD5 (32), SHA-1 (40), SHA-256 (64), SHA-384 (96), and SHA-512 (128) lengths, plus W3C Subresource Integrity (SRI) hashes (`sha256-...`, `sha384-...`, `sha512-...`, https://www.w3.org/TR/SRI/).
- **UUIDs**: RFC 4122 / RFC 9562 UUID format (`8-4-4-4-12` hex, https://www.rfc-editor.org/rfc/rfc9562).
- **Placeholders & Examples**: Official AWS documentation examples (`AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`), jwt.io `John Doe` example, template interpolations (`${...}`, `{{...}}`, `<...>`), placeholder words (`example`, `placeholder`, `changeme`, `your_api`, `dummy`, `redacted`, `fake_key`, etc.), repeated runs (`xxxxxx`, `000000`), and short periodic repeats.
- **Non-Secrets**: Minified JS syntax blobs, CSS functions / SVG path data (`d="M..."`), public X.509 certificates and public keys, passwordless database URLs, and ordinary camelCase/snake_case identifiers.

---

## 2. Endpoint & Source Map Extraction (`scanEndpoints`)

- **Single-Pass O(N) JavaScript Lexer**: Parses strings (`'...'`, `"..."`) and template literals (`` `...` ``) while skipping line/block comments and regex literals (disambiguating `/` division vs regex literal using standard JS expression-start grammar rules).
- **Source Map Metadata**: Extracts `//# sourceMappingURL=...`, `//@ sourceMappingURL=...`, and `/*# sourceMappingURL=... */` from comments strictly as metadata (never fetched). Reference: Source Map Revision 3 Proposal / ECMA-426: https://tc39.es/ecma426/
- **HTTP Client & Router Contexts**:
  - `fetch(url, { method })`, `xhr.open(method, url)`, `axios`/`client` `.get/.post/.put/.patch/.delete/.head/.options()`, `new WebSocket(url)`, `new EventSource(url)`, `navigator.sendBeacon(url)`.
  - Object properties (`url`, `uri`, `endpoint`, `path`, `route`, `action`, `href`, `to`, `baseURL`, `graphqlUrl`, `wsUrl`) and router calls (`navigate`, `push`, `replace`, `assign`, `pushState`).
  - String concatenations (`"/api/users/" + id + "/orders"`) and template interpolations (`` `/api/v1/users/${encodeURIComponent(id)}` ``).
  - HTML `<form action method>` (with `<input|select|textarea name>` parameter extraction), `<a href>`, HTMX (`hx-get`/`hx-post`/`hx-put`/`hx-patch`/`hx-delete`), and `data-url`/`data-endpoint`/`data-api` attributes.
- **Decoy Suppression**: Rejects IANA MIME types (`application/json`, `text/html`, `image/svg+xml`, `multipart/form-data`, etc., https://www.iana.org/assignments/media-types/media-types.xhtml), regex literals, comments, W3C/SOAP/OpenXML/schema XML namespaces (`www.w3.org`, `schemas.xmlsoap.org`, etc.), date strings (`2026/12/29`, `MM/DD/YYYY`), relative module imports (`./utils`), and frontend static assets (`.css`, `.png`, `.svg`, `.woff2`, `.js`, `.map`, `/static/`, `/assets/`), while preserving data-export API endpoints (e.g. `/api/v1/export/customers.csv`).
- **Deduplication & Coordinates**: Deduplicates by normalized path (`:id`, `{id}`, `${id}` -> `{param}`), merges parameter sets, upgrades `UNKNOWN` methods when a concrete method is observed, and records exact 1-indexed `file:line:col` via O(log L) binary search over precomputed line offsets.

---

## 3. Cloud Storage Bucket Extraction (`scanBuckets`)

Report-only extraction from loaded source text and observed passive network URLs. Query strings (such as presigned URL signatures or Azure SAS tokens) are stripped from reported URLs so credentials are never leaked.

| Provider | Formats Recognized | Public Documentation Reference |
| --- | --- | --- |
| `aws-s3` | Virtual-hosted (`https://<bucket>.s3[.<region>|-<region>].amazonaws.com/...`, dualstack, website, accelerate), path-style (`https://s3[.<region>].amazonaws.com/<bucket>/...`), and `s3://<bucket>/...`. | AWS S3 Virtual Hosting of Buckets: https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html |
| `gcs` | Path-style (`https://storage.googleapis.com/<bucket>/...`), virtual-hosted (`https://<bucket>.storage.googleapis.com/...`), XML/console (`https://storage.cloud.google.com/<bucket>/...`), JSON API (`https://googleapis.com/storage/v1/b/<bucket>`), and `gs://<bucket>/...`. | Google Cloud Storage Request Endpoints: https://cloud.google.com/storage/docs/request-endpoints |
| `azure-blob` | `https://<account>.blob.core.windows.net[/<container>/...]` (plus `usgovcloudapi.net` and `chinacloudapi.cn`). | Microsoft Learn -- Naming and Referencing Containers, Blobs, and Metadata: https://learn.microsoft.com/en-us/rest/api/storageservices/naming-and-referencing-containers--blobs--and-metadata |

---

## 4. Evidence-Backed Technology Detection (`detectTech`)

Every reported technology includes concrete `evidence: [{ source, detail }]`. The `version` field is **strictly omitted** unless an explicit version number appears in the observed evidence string. Cookie detection inspects cookie **names only** (never values).

| Technology | Category | Evidence Clues | Public Documentation Reference |
| --- | --- | --- | --- |
| `nginx` | web-server | `Server: nginx[/ver]` | RFC 9110 Section 10.2.4 (`Server`): https://www.rfc-editor.org/rfc/rfc9110#name-server; nginx `server_tokens`: https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens |
| `OpenResty` | web-server | `Server: openresty[/ver]` | OpenResty Documentation: https://openresty.org/en/ |
| `Apache HTTP Server` | web-server | `Server: Apache[/ver]` | Apache `ServerTokens` Directive: https://httpd.apache.org/docs/current/mod/core.html#servertokens |
| `Microsoft IIS` | web-server | `Server: Microsoft-IIS[/ver]` | Microsoft Learn -- IIS HTTP Response Headers: https://learn.microsoft.com/en-us/iis/configuration/system.webserver/httpprotocol/customheaders/ |
| `Caddy` | web-server | `Server: Caddy` | Caddy Server HTTP Docs: https://caddyserver.com/docs/ |
| `Envoy` | web-server | `Server: envoy`, `X-Envoy-Upstream-Service-Time` | Envoy Proxy HTTP Headers: https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers |
| `Cloudflare` | cdn | `Server: cloudflare`, `CF-Ray`, `CF-Cache-Status`, cookies `__cf_bm` / `cf_clearance` | Cloudflare HTTP Request/Response Headers & Cookies: https://developers.cloudflare.com/fundamentals/reference/http-headers/ and https://developers.cloudflare.com/fundamentals/reference/policies-compliances/cloudflare-cookies/ |
| `Amazon CloudFront` | cdn | `X-Amz-Cf-Id`, `X-Amz-Cf-Pop`, `Via: ... CloudFront` | AWS CloudFront HTTP Response Headers: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/RequestAndResponseBehaviorCustomOrigin.html |
| `Amazon S3` | hosting | `Server: AmazonS3` | AWS S3 Common Response Headers: https://docs.aws.amazon.com/AmazonS3/latest/API/RESTCommonResponseHeaders.html |
| `Fastly` | cdn | `X-Fastly-Request-ID`, `Fastly-Debug-Digest` | Fastly Docs -- HTTP Headers: https://www.fastly.com/documentation/reference/http/http-headers/ |
| `Akamai` | cdn | `X-Akamai-Transformed`, `Akamai-GRN`, cookies `ak_bmsc` / `bm_sz` | Akamai TechDocs -- Edge Diagnostics & Bot Manager Headers: https://techdocs.akamai.com/ |
| `Varnish` | cdn | `X-Varnish`, `Via: ... varnish` | Varnish Cache Documentation: https://varnish-cache.org/docs/ |
| `Vercel` | hosting | `Server: Vercel`, `X-Vercel-Id`, `X-Vercel-Cache` | Vercel Docs -- Response Headers: https://vercel.com/docs/headers/response-headers |
| `Netlify` | hosting | `Server: Netlify`, `X-NF-Request-ID` | Netlify Docs -- Custom Headers & Request IDs: https://docs.netlify.com/routing/headers/ |
| `Express` | backend | `X-Powered-By: Express`, cookie `connect.sid` | Express Security Best Practices (`x-powered-by`) & `express-session`: https://expressjs.com/en/advanced/best-practice-security.html |
| `PHP` | backend | `X-Powered-By: PHP[/ver]`, cookie `PHPSESSID` | PHP Manual -- `expose_php` & `session.name`: https://www.php.net/manual/en/session.configuration.php#ini.session.name |
| `ASP.NET` / `ASP.NET MVC` | backend | `X-Powered-By: ASP.NET`, `X-AspNet-Version`, `X-AspNetMvc-Version`, cookies `ASP.NET_SessionId` / `.AspNetCore.*` | Microsoft Learn -- ASP.NET Session State & Antiforgery Cookies: https://learn.microsoft.com/en-us/aspnet/core/fundamentals/app-state |
| `Laravel` | backend | Cookie `laravel_session` | Laravel Documentation -- HTTP Session Configuration: https://laravel.com/docs/session |
| `Django` | backend | Cookies `csrftoken` + `sessionid` or `django_language` | Django Documentation -- Sessions & CSRF: https://docs.djangoproject.com/en/stable/topics/http/sessions/ |
| `Ruby on Rails` | backend | `<meta name="csrf-param" content="authenticity_token">`, `X-Powered-By: Phusion Passenger[/ver]` | Ruby on Rails Guides -- Securing Rails Applications (CSRF): https://guides.rubyonrails.org/security.html#cross-site-request-forgery-csrf |
| `Java Servlet` | backend | Cookie `JSESSIONID` | Jakarta Servlet Specification (`JSESSIONID`): https://jakarta.ee/specifications/servlet/ |
| `Spring Boot` | backend | `X-Application-Context` | Spring Boot Reference Documentation: https://docs.spring.io/spring-boot/ |
| `Next.js` | frontend | `X-Powered-By: Next.js`, `X-Nextjs-Cache`, `<meta name="generator">`, script `/_next/static/`, global `window.__NEXT_DATA__` | Next.js Documentation: https://nextjs.org/docs/app/api-reference/config/next-config-js/poweredByHeader |
| `Nuxt` | frontend | Script `/_nuxt/`, global `window.__NUXT__` / `window.$nuxt` | Nuxt Documentation: https://nuxt.com/docs |
| `SvelteKit` | frontend | Script `/_app/immutable/`, global `window.__sveltekit` | SvelteKit Documentation: https://svelte.dev/docs/kit |
| `React` | frontend | Script `react[-dom][@.-ver]` / `react.production.min.js`, global `window.React` | React Documentation: https://react.dev/ |
| `Vue.js` | frontend | Script `vue[@.-ver]` / `vue.global.prod.js`, global `window.__VUE__` / `window.Vue` | Vue.js Documentation: https://vuejs.org/ |
| `Angular` | frontend | Script `angular[@.-ver]`, global `window.getAllAngularRootElements` / `window.angular` / `window.ng` | Angular Documentation: https://angular.dev/ |
| `jQuery` | library | Script `jquery[-.ver].js`, global `window.jQuery` | jQuery API Documentation: https://api.jquery.com/ |
| `WordPress` | cms | `<meta name="generator" content="WordPress ...">`, `X-Pingback: .../xmlrpc.php`, scripts `/wp-content/` or `/wp-includes/`, cookies `wordpress_logged_in_*` / `wp-settings-*` | WordPress Developer Resources: https://developer.wordpress.org/ |
| `Drupal` | cms | `<meta name="generator" content="Drupal ...">`, `X-Generator: Drupal ...`, `X-Drupal-Cache` | Drupal Documentation: https://www.drupal.org/docs |
| `Shopify` | ecommerce | `X-ShopId`, `X-ShardId`, script `cdn.shopify.com`, global `window.Shopify` | Shopify Developer Documentation: https://shopify.dev/docs |
| `Hugo` / `Gatsby` / `Astro` | frontend | `<meta name="generator" content="...">` | Official generator meta tags: https://gohugo.io/, https://www.gatsbyjs.com/, https://astro.build/ |

---

## 5. Budgets, Truncation, CSV Safety & Pagination

- **Default Limits (`DEFAULTS`)**:
  - `maxBytes`: 524,288 bytes (512 KiB) per file
  - `maxMs`: 120 ms per file
  - `totalMaxMs`: 500 ms across a multi-source `buildReconReport` call
  - `maxFindingsPerFile`: 500
  - `maxBase64Candidates`: 128 per file (`maxBase64TokenLen`: 4,096 chars, `maxBase64TotalBytes`: 64 KiB)
  - `pageLimit`: 30 items per `formatReconPage` call (clamped to `1..200`), `pageMaxBytes`: 32,768 bytes
- **Explicit Truncation Reporting**: Every scanner and paginator returns `{ truncated: boolean, truncationReasons: string[] }` using canonical reason codes (`max_bytes_exceeded`, `max_ms_exceeded`, `total_max_ms_exceeded`, `max_findings_exceeded`, `max_base64_budget_exceeded`, `page_limit`).
- **CSV Formula Injection Neutralization (`sanitizeCsvCell`)**:
  - Neutralizes any cell starting with `=`, `+`, `-`, `@`, `\t`, or `\r` -- including cells with leading ASCII whitespace before `=`, `+`, `-`, `@` -- by prefixing a single quote (`'`), strips NUL bytes, and applies RFC 4180 double-quote escaping (`"` -> `""`) whenever `,`, `"`, `\r`, `\n`, or `\t` is present.
  - References: OWASP CSV Injection: https://owasp.org/www-community/attacks/CSV_Injection; RFC 4180: https://www.rfc-editor.org/rfc/rfc4180
