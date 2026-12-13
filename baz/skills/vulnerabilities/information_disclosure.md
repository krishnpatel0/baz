---
name: information-disclosure
description: Information disclosure testing covering error messages, debug endpoints, metadata leakage, and source exposure
---

# Information Disclosure

Information leaks accelerate exploitation by revealing code, configuration, identifiers, and trust boundaries. Treat every response byte, artifact, and header as potential intelligence. Minimize, normalize, and scope disclosure across all channels.

## Attack Surface

- Errors and exception pages: stack traces, file paths, SQL, framework versions
- Debug/dev tooling reachable in prod: debuggers, profilers, feature flags
- DVCS/build artifacts and temp/backup files: .git, .svn, .hg, .bak, .swp, archives
- Configuration and secrets: .env, phpinfo, appsettings.json, Docker/K8s manifests
- API schemas and introspection: OpenAPI/Swagger, GraphQL introspection, gRPC reflection
- Client bundles and source maps: webpack/Vite maps, embedded env, `__NEXT_DATA__`, static JSON
- Headers and response metadata: Server/X-Powered-By, tracing, ETag, Accept-Ranges, Server-Timing
- Storage/export surfaces: public buckets, signed URLs, export/download endpoints
- Observability/admin: /metrics, /actuator, /health, tracing UIs (Jaeger, Zipkin), Kibana, Admin UIs
- Directory listings and indexing: autoindex, sitemap/robots revealing hidden routes

## High-Value Surfaces

### Errors and Exceptions

- SQL/ORM errors: reveal table/column names, DBMS, query fragments
- Stack traces: absolute paths, class/method names, framework versions, developer emails
- Template engine probes: `{{7*7}}`, `${7*7}` identify templating stack
- JSON/XML parsers: type mismatches leak internal model names

### Debug and Env Modes

- Debug pages: Django DEBUG, Laravel Telescope, Rails error pages, Flask/Werkzeug debugger, ASP.NET customErrors Off
- Profiler endpoints: `/debug/pprof`, `/actuator`, `/_profiler`, custom `/debug` APIs
- Feature/config toggles exposed in JS or headers

### DVCS and Backups

- DVCS: `/.git/` (HEAD, config, index, objects), `.svn/entries`, `.hg/store` → reconstruct source and secrets
- Backups/temp: `.bak`/`.old`/`~`/`.swp`/`.swo`/`.tmp`/`.orig`, db dumps, zipped deployments
- Build artifacts: dist artifacts containing `.map`, env prints, internal URLs

### Configs and Secrets

- Classic: web.config, appsettings.json, settings.py, config.php, phpinfo.php
- Containers/cloud: Dockerfile, docker-compose.yml, Kubernetes manifests, service account tokens
- Credentials and connection strings; internal hosts and ports; JWT secrets

### API Schemas and Introspection

- OpenAPI/Swagger: `/swagger`, `/api-docs`, `/openapi.json` — enumerate hidden/privileged operations
- GraphQL: introspection enabled; field suggestions; error disclosure via invalid fields
- gRPC: server reflection exposing services/messages

### Client Bundles and Maps

- Source maps (`.map`) reveal original sources, comments, and internal logic
- Client env leakage: `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` variables; embedded secrets
- `__NEXT_DATA__` and pre-fetched JSON can include internal IDs, flags, or PII

### Headers and Response Metadata

- Fingerprinting: Server, X-Powered-By, X-AspNet-Version
- Tracing: X-Request-Id, traceparent, Server-Timing, debug headers
- Caching oracles: ETag/If-None-Match, Last-Modified/If-Modified-Since, Accept-Ranges/Range

### Storage and Exports

- Public object storage: S3/GCS/Azure blobs with world-readable ACLs or guessable keys
- Signed URLs: long-lived, weakly scoped, re-usable across tenants
- Export/report endpoints returning foreign data sets or unfiltered fields

### Observability and Admin

- Metrics: Prometheus `/metrics` exposing internal hostnames, process args
- Health/config: `/actuator/health`, `/actuator/env`, Spring Boot info endpoints
- Tracing UIs: Jaeger/Zipkin/Kibana/Grafana exposed without auth

### Cross-Origin Signals

- Referrer leakage: missing/weak referrer policy leading to path/query/token leaks to third parties
- CORS: overly permissive Access-Control-Allow-Origin/Expose-Headers revealing data cross-origin; preflight error shapes

### File Metadata

- EXIF, PDF/Office properties: authors, paths, software versions, timestamps, embedded objects

### Cloud Storage

- S3/GCS/Azure: anonymous listing disabled but object reads allowed; metadata headers leak owner/project identifiers
- Pre-signed URLs: audience not bound; observe key scope and lifetime in URL params

## Key Vulnerabilities

### Differential Oracles

- Compare owner vs non-owner vs anonymous for the same resource
- Track: status, length, ETag, Last-Modified, Cache-Control
- HEAD vs GET: header-only differences can confirm existence
- Conditional requests: 304 vs 200 behaviors leak existence/state

### CDN and Cache Keys

- Identity-agnostic caches: CDN/proxy keys missing Authorization/tenant headers
- Vary misconfiguration: user-agent/language vary without auth vary leaks content
- 206 partial content + stale caches leak object fragments

### Cross-Channel Mirroring

- Inconsistent hardening between REST, GraphQL, WebSocket, and gRPC
- SSR vs CSR: server-rendered pages omit fields while JSON API includes them

## Triage Rubric

- **Critical**: Direct disclosure of secrets that provide broad privileged control, with successful use validated where safe
- **High**: Direct disclosure of highly sensitive data, cross-tenant data, or credentials with serious demonstrated access
- **Medium**: Unauthorized access to a limited set of genuinely restricted data, or a fully validated chain from the disclosure to a concrete security consequence
- **Low**: Limited unauthorized disclosure with modest sensitivity and no serious direct consequence
- **Informational / no report**: Public or intended client data, generic headers, internal names or private addresses, versions without a reachable exploit, and source maps or diagnostics that expose no secrets or restricted source

Do not assign Confidentiality Low merely because information helps reconnaissance. CVSS C:L requires actual access to restricted information. If a path, hostname, version, source map, schema, or debug value only suggests a possible second vulnerability, either validate that complete chain and score its demonstrated outcome or leave C:N and omit the vulnerability report.

## Exploitation Chains

### Credential Extraction
- DVCS/config dumps exposing secrets (DB, SMTP, JWT, cloud)
- Keys → cloud control plane access

### Version to CVE
1. Derive precise component versions from headers/errors/bundles
2. Map to known CVEs and confirm reachability
3. Execute minimal proof targeting disclosed component

### Path Disclosure to LFI
1. Paths from stack traces/templates reveal filesystem layout
2. Use LFI/traversal to fetch config/keys

### Schema to Auth Bypass
1. Schema reveals hidden fields/endpoints
2. Attempt requests with those fields; confirm missing authorization

## Testing Methodology

1. **Build channel map** - Web, API, GraphQL, WebSocket, gRPC, mobile, background jobs, exports, CDN
2. **Establish diff harness** - Compare owner vs non-owner vs anonymous; normalize on status/body length/ETag/headers
3. **Trigger controlled failures** - Malformed types, boundary values, missing params, alternate content-types
4. **Enumerate artifacts** - DVCS folders, backups, config endpoints, source maps, client bundles, API docs
5. **Correlate to impact** - Versions→CVE, paths→LFI/RCE, keys→cloud access, schemas→auth bypass


## False Positives

- Intentional public docs or non-sensitive metadata with no exploit path
- Generic errors with no actionable details
- Redacted fields that do not change differential oracles
- Version banners with no exposed vulnerable surface and no chain
- Owner-visible-only details that do not cross identity/tenant boundaries


## Pro Tips

1. Start with artifacts (DVCS, backups, maps) before payloads; artifacts yield the fastest wins
2. Normalize responses and diff by digest to reduce noise when comparing roles
3. Hunt source maps and client data JSON; they often carry internal IDs and flags
4. Probe caches/CDNs for identity-unaware keys; verify Vary includes Authorization/tenant
5. Treat introspection and reflection as configuration findings across GraphQL/gRPC
6. Mine observability endpoints last; they are noisy but high-yield in misconfigured setups
7. Chain quickly to a concrete risk and stop—proof should be minimal and reversible

## Probe → signal

| Probe | Vulnerable signal |
|---|---|
| API responses vs UI: diff JSON fields against what the page shows | extra fields (email, phone, internal ids, tokens, `is_admin`, hashes) returned to other users |
| Other users' profiles/objects via public endpoints, GraphQL types, search/autocomplete | PII of users who never made it public |
| Error triggering: bad types, missing params, invalid JSON, very long input | stack traces with secrets, SQL, internal hosts (low unless secrets) |
| Debug/ops endpoints: `/actuator/env`, `/debug`, `/_profiler`, `/server-status`, `/metrics`, `/.env`, `/config.json`, `/phpinfo.php`, `/graphql` introspection | config, credentials, internal topology |
| Source/artifact exposure: `/.git/HEAD`, `/.svn/entries`, `/.DS_Store`, `*.map`, `backup.zip`, `*.bak`, `~` files | source code, secrets (`reconnaissance/javascript_analysis`, `secret_validation`) |
| Storage: public buckets/blobs, signed URLs that never expire, directory listings | customer files |
| Caching: authenticated responses cached publicly (`Cache-Control` missing, `cache_poisoning` deception) | another user's data served to you |
| Third parties: tokens/PII in URLs leaking via `Referer`, analytics, logs | token at a third party |

Quick wordlist pass for exposed files:
`ffuf -u https://target/FUZZ -w /opt/wordlists/discovery/quickhits.txt -mc 200,206 -fs <404 size>`
(`backup.txt` for backup names, `spring-boot.txt` for actuator paths).

### Exposed `.git` — prove it, then mine it

```bash
T=https://target.com
curl -s $T/.git/HEAD                       # "ref: refs/heads/main" = real repo, not a soft-404
curl -s $T/.git/config                     # remote URL, sometimes credentials in it
curl -s $T/.git/logs/HEAD | tail -5        # recent commits: author, message
# one object proves source read: take a hash from logs/HEAD
h=<40-hex>; curl -s $T/.git/objects/${h:0:2}/${h:2} | python3 -c "import sys,zlib;print(zlib.decompress(sys.stdin.buffer.read())[:400])"
```

There is no git dumper in the sandbox. When the index is readable, walk it in
Python (`/.git/index` lists every path and blob hash; fetch each blob as above)
into `/workspace/extra/<host>-git/`, then `gitleaks dir` / `trufflehog filesystem`
on it. Report counts and file names; validate any secret per
`reconnaissance/secret_validation`.

### Source maps

`sourcemapper -url https://target.com/static/js/main.abc.js.map -output /workspace/extra/<host>-src`
rebuilds the original tree; grep it for `apiKey`, `secret`, internal hosts and
admin routes (`reconnaissance/javascript_analysis`). A map with no secrets or
restricted logic is informational.

## Real-world patterns

`search_disclosed_reports(query="<data> exposed via <feature>", vuln_class="information_disclosure")`:

- HackerOne #489146 — confidential user data via GraphQL; #2032716 — any hacker's email via a GraphQL mutation ($12,500); #807448 — emails of users invited by username ($7,500).
- GitLab #509924 — model serialization exposing all runner tokens ($12,000); #850447 — workhorse bypass reading allowed-path files ($10,000).
- Starbucks #716292, Snapchat #396467 — API keys and tokens leaked through public repositories.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_disclosed_reports` for the full write-ups):

- **Export features.** "Export as zip/CSV/PDF" and data exports that include removed attachments, hidden comments or partially disclosed content (several $10k+ reports). Always compare the export with the UI.
- **Whole-model serialisation.** Endpoints that return a full model (`to_json`) leak tokens and secrets — runner tokens, API keys — when a feature lets you reference an object you cannot otherwise read.
- **Mutation responses.** GraphQL mutations (invite, add collaborator) that return the invitee's email or token for any username.
- **Caching of personal responses.** `Set-Cookie` or user data on responses marked `Cache-Control: public`.
- **State side effects.** Changing one setting (email, plan) silently resets a privacy setting.
- **Existence oracles.** Counts and error differences that reveal private objects (private programs, reports, repositories).

## Proof standard (Baz)

- The exact field and whose data it is (your second account's, or redacted samples), the request that returns it, and why it's not intended to be visible.
- For secrets: validate per `reconnaissance/secret_validation` and show the identity/privilege, never use it.
- Counts over content: "endpoint returns email+phone for any of ~N users" with one redacted example.
- Every non-None CVSS impact metric needs evidence of restricted data actually exposed; a version, path or hostname alone scores C:N (Triage Rubric above).

## Triage reality

- Informative: versions, stack traces without secrets, internal IPs, `robots.txt`, usernames/emails already public, "verbose headers".
- Paid: PII of other users, credentials/tokens/API keys that work, source code with secrets, other tenants' data.
## Tells from disclosed reports
- **The biggest payouts are credentials:** a GitHub token ($50k), a certificate in a git repo ($40k), Artifactory credentials on GitHub, CI logs (Travis), employees' public repos. Prove scope with one harmless call.
- **Exposed internal services:** Jenkins, Grafana, Zeppelin ($35k), Presto, Kubernetes, Elasticsearch, Memcache, Spring Actuator ($12.5k), Confluence.
- **Over-serialised responses:** JSON returning the whole model, including tokens (GitLab runner tokens, $12k), and invitee emails in mutation responses ($12.5k).
- **Exports and zips** containing internal attachments (HackerOne $12.5k, $10k).
- **Memory leaks from parsers** (librsvg leaking AWS keys, $8.8k). Converters return uninitialised memory.
- **Cross-origin identity leaks:** cookie-dependent JS (`sw.js` user id), error- or timing-based oracles, discoverability bypasses through other clients.
- **Not paid:** versions, stack traces without secrets, internal IPs, generic directory listings.
- **Error pages that dump config.** Fuzzing one parameter with unusual encodings made a GitLab customers page throw an error showing `secret_key_base` ($3.5k), which signs and decrypts Rails cookies. Feed every parameter odd bytes (`%ff`, `%c0%ae`, `%00`, overlong UTF-8, `[]`, `{}`) and read the full error body, not just the status.
- **Distance gives location.** Bumble returned distance to other users rounded but recomputed on every move; setting the attacker's location three times and trilaterating located the victim to within 5 m. Any "X km away" or "nearby" feature with a location you can set is a target.
- **Data in JS responses read cross-origin (XSSI).** GitLab served private snippets as a `.js` template that any site could include, then read through a defined function or CSS. Look for authenticated endpoints returning JavaScript or JSONP (`.js`, `callback=`) and include them from your own page.
- **Error-based identity oracles.** Twitter's response to a cross-site request differed (load vs error event) depending on whether the viewer was a given user, identifying visitors ($1.5k). Compare `onload`/`onerror`, frame counts and timing for one known user vs another.
- **Profiling and metrics endpoints.** An exposed Cortex ingest server served Go `pprof` with full command-line arguments (Shopify, $6.3k). Check `/debug/pprof/cmdline`, `/debug/vars`, `/metrics`, `/actuator/env`, `/server-status`, `/_status` on every non-standard host.
- **Unauthenticated email-driven processes.** GitLab deleted accounts on a GDPR email from a spoofed sender address. When a process acts on inbound email (`gdpr@`, `support@`, `delete@`), check SPF/DMARC of the sender domain and whether the request is verified.
- **Membership that outlives access.** After leaving a private program, `/reports/<id>.json` still returned its state (HackerOne). Leave, get removed or get downgraded, then replay the old object URLs. Also check feeds, subscriptions, todos, notification emails and policy-update mails, which often keep flowing after removal (GitLab #853355, #880863; HackerOne #177484).
- **Employee desktop apps and releases.** Unpack an Electron `app.asar` or a released installer and grep it: GitHub PATs with org-wide scope (Shopify, $50k #1087489), an "Environment" menu showing a Slack token (Grab #397527), hardcoded AWS keys in an `.msi` (8x8 #1368690). Prove scope without abusing it, for example the sha512 of one private file.
- **Mobile bundles hold build secrets.** `Podfile` with git credentials in an iOS IPA (Shopify #124100), `cloudinary://key:secret` in an APK (Reverb #351555, still valid after the "fix" in #367581). Unzip and grep before reaching for dynamic tests.
- **GraphQL ways around parent authorisation.** `node(id:"gid://app/Type/N")` looks up an object directly and skips the parent's check (#978143). `users{}` connections, huge `first:` on lists (check each item's `isPrivate`), `_or` where only the first branch goes through the secure schema (#645299), `where`/`aggs` arguments that act as oracles on hidden values (#1276992, #1838329). Swap `me` for `user(username:"victim")` (#316810). GraphQL also returns system notes and private flags that REST/UI hide (GitLab #633001). WebSocket subscriptions and mobile/POS endpoints often skip staff-permission checks (Shopify #1023669, #917875).
- **Hidden-in-UI is not hidden in the payload.** Boolean/null fields the UI never shows (read receipts, `report_sources`, `vpn_suspended`, coordinates when the address is hidden), `profile_metrics.json`, an `employee_email` accepted as an extra metrics column (TikTok Ads #1575560, $1k). Diff every field against the screen, and add unexpected field/column names to list-type requests.
- **Filter, sort and search as oracles.** Sort or filter on a hidden attribute (`total_awarded_amount`, #2310620), search hits on redacted words (#685909), duplicate-detection answers (#247628), char-by-char prefix search (`PREFIX_a`, `PREFIX_b`...) against hidden text (#2213251), and an `aggs`/aggregate subtraction over time (#696266). A float metric with 14 decimals can be solved back to the hidden counts (#306733).
- **NoSQL operators in id/query params.** Rocket.Chat and other Meteor/Mongo apps accept `{"$regex":"^a"}` or `{"$ne":""}` in method args and in the JSON `query` param of REST list routes (`users.list` #1140631, `chat.getThreadsList` #1446767, `getS3FileUrl` #1458020, `actionLinkHandler` #1406953, livechat tokens #2580062). Try regex objects on every id parameter and extract char by char.
- **Order of checks leaks membership.** Slash commands and RPCs that check membership before permission (`/mute`, `getUsersOfRoom`, `getRoomRoles`) answer "is X in this private channel" for anyone (Rocket.Chat #1445810). Sister endpoints are often left unprotected after a block or removal (VK `likes.isLiked` after block, #111417).
- **Reference macros and renderers fetch private objects.** Markdown/GFM cross-links that resolve differently for private projects (GitLab #495497, #133717 even leaks the external tracker URL), `{F18}` file macros in Phabricator (#221950), Graphviz `image`/`shapefile` attributes reading local files (#88395), oEmbed/publish/embed endpoints (publish.twitter.com ?url= private, #174721; Vimeo legacy oembed returns private titles, #111386), ad-preview tools, wiki embeds (VK #341675, #1056686).
- **Integration URL swap steals the stored token.** Change a webhook/Sentry/base URL to your host and the saved token is sent there (GitLab #2104591, Phabricator #1161141 critical). Look in every integration settings form where a token is saved and the URL is editable.
- **Export, CSV and report routes keyed by handle.** `/organizations/<handle>/assets/download_pending_reviews.csv` style routes with no authz (HackerOne #1787644, #2421796); guardian checks on user-list CSV bypassed (Discourse #228399); exports de-anonymise via avatar URLs (Liberapay #2286764); a PDF `?redact_usernames=true` still leaks letters (#2054222); redaction by overlay shape in PPT/PDF is removable (DoD #693943).
- **Public CI artifacts and logs.** Travis/CircleCI/Taskcluster `live.log`, `/project/.../artifacts`, injected env var pages (`/job/<j>/<n>/injectedEnvVars`), `mitmproxy.log` artifacts with API keys (Mozilla #3243860), a failing `git push -q` still prints the token (#215625). Check old Docker Hub tags and images: pull and grep config and `node_modules` test files (Mozilla #2401648, #2412983).
- **Recon from archives and search.** `web.archive.org/cdx/search/cdx?url=host/*&collapse=urlkey&fl=original` then grep `key=`, `token=`, `invitation` (Mozilla #2380084, WakaTime #3098717); `site:` dorks for join/invite links and indexed reset tokens (Khan #1514356, Upserve #322988); public Postman workspaces and environments (MetaMask #1523651); gitleaks/trufflehog across every public repo of the org including old PR diffs; infostealer/VirusTotal URL dumps with `user:pass@` (usually $0 and out of scope, so verify scope first).
- **S3 and bucket variations.** Take an object URL the app gives you and request the bucket root (Shopify #1021906). `AuthenticatedUsers` ACL lists with any free AWS creds when anonymous fails (Twitter #278191). A `%0A` appended to a proxied path reached the bucket root listing, paginate with `?marker=` (#460928). Error `NoSuchBucket` on a CDN path means the bucket can be claimed (rubygems #2262939).
- **Doc and image converters read local files.** LibreOffice thumbnailing returned a local file and AWS creds (Slack #671935); HEIC to PNG via ImageMagick plus SVG `xlink:href` (Nextcloud #1261413); magic-byte coder dispatch: a `.heic` starting `%!PS-Adobe` ran Ghostscript and read `/tmp` (Discourse #3738834); FFmpeg HLS/AVI `GAB2` local read (VK #226756); ImageMagick GIF memory leak (CVE-2017-15277, #315256), bypass "no gif" with `.png/.bmp/.tiff` names (#302885). Upload polyglots with mismatched extensions.
- **Import/restore with symlinks and DB connectors.** Project import or backup tars with a symlink to `/etc/passwd` return the file (GitLab #178152, Discourse #213558); a user-supplied MySQL connector pointed at your rogue server runs `LOAD DATA LOCAL INFILE` to read client files (#719875, #156511); a symlink in a Pages build exposes build env (Cloudflare #1754811).
- **Metadata survives conversion.** HEIC to PNG kept GPS (Reddit #1069039); group logos keep EXIF (GitLab #446238); anonymous/alias profiles embed the real profile id in image metadata (LINE #927338). Test HEIC/WebP/TIFF/PNG, not only JPEG.
- **Masked in text, whole in the DOM.** Collaborator email on avatar hover (#269230), full phone put in the input of a "can't access email" flow (LinkedIn #2534458), Airflow "Rendered Template" unmasks encoded secrets (#2209665) and the audit log page is unmasked (#2828263), SSR state blobs (`data-hypernova-key` JSON) carry owner email on "private" listings (Shopify #421009).
- **Pre-acceptance and pre-verification data.** Friend request, ride offer, invite and signup flows return the target's phone, location or email before the other side accepts (inDrive #1785079, Zenly #1245741, Uber `passwordless-signup` #225243). "Add email" responses that include the verification token let you verify the victim's address (Mozilla Monitor #2387297).
- **Invite and referral codes.** `/invitations/<token>.json` lists invitee email or the whole team (#807448, #283014), invite-code create responses return inviter UUIDs (Uber #145150, #178503), short referral codes are enumerable (Uber #125200, $3k). Request the JSON variant of every invite URL.
- **Content negotiation and extension variants.** The same URL with `Accept: application/json`, `.json`, `.atom`, or on a preview/alternate host (`shopifypreview.com`, Google feed channel) skips the privacy or password check (FetLife #1424291, Shopify #1256375, #1584718, #3000510). Alternate clients (Vimeo couch mode, #155618) do the same.
- **Cache deception details.** Append `/x.jpeg` (or `.avif`, which bypassed Cloudflare Cache Deception Armor, #1391635) to a dynamic path that holds the session token or PII in its body (Expedia #1698316). Rails ActiveStorage responses with `Set-Cookie` and `Cache-Control: public` (#3082917); app-level cache keys without a user id leak previews across users (Nextcloud #1767503).
- **Reflected request dumps.** A 404 or debug page that echoes all request headers, including HttpOnly cookies, turns self-XSS or CRLF into session theft (#792998); the cookie `0=1` trick dumps all cookie names (Automattic #310105, low). Cookie values rendered to support agents expose agent IPs (CS Money #1067809).
- **Unauth internal tools behind "SSO".** Jenkins/Grafana/internal dashboards that accept any Google or guest login (Snap #231460 $15k, #663628 $10k); Sidekiq, Cortex, Prometheus, Grafana `/api/datasources/proxy/1/api/v1/` queries (#764731, R3 #1200583); staging MailDev/MailHog open, so trigger a password reset and read the mail (Automattic #1067547). Alternate ports (8080, 8081) and same-IP neighbour vhosts hold source and keys (Zomato #167859, Uber #439223); try the target's IP with a different `Host` (Acronis #1008364) or blank Host over HTTP/1.0 (#548094).
- **Path and proxy tricks to reach restricted files.** `..;/` behind nginx into Tomcat manager (LINE #988877), `;` appended to bypass 401 on env endpoints (DoD #1106009), `/static../` alias traversal (#317201), doubled slash `/wp-json/wp/v2//users` and trailing `/wp-login.php/` past WAF rules (#743643), 403 root but `/WEB-INF/` and `/META-INF/` listable (Bitmoji #301812), `file.ashx?path=web.config` handlers (DoD #684836), `/.1.json` / `.infinity.json` on AEM (DoD #1939272), and Spring Actuator Jolokia file read (8x8 #1641661).
- **Log, trace and debug files by pattern.** `Trace.axd`, `elmah.axd`, `sqlnet.log` in Oracle EBS (Uber #410187), dated `Log_DD-MM-YYYY.txt` (MTN #1239633), `/getEnvVars`-style endpoints (DoD #1720278), Sinatra `show_exceptions` env dump (#315205), `.DS_Store` to find hidden paths (Twitter #142549), PhpDebugBar leaking creds (Uber #1883806), Laravel Ignition (CVE-2021-3129) and `.env` (Starbucks #401098).
- **Error shapes that name things.** "application X not found" enumerates names (ArgoCD, #1916583); "insufficient funds" on someone else's id (#293299); CSV import errors emailed with DB text (Shopify #237597); a 4-byte emoji in an email field exposes DB charset errors (Unikrn #866271); sending an array for a string parameter (`x[]=`) triggers PHP warnings with paths (Localize #7888).
- **Signed tokens decode.** Rails `BAh...--sig` cookies and tokens are base64 Marshal, so decode them to read embedded email (Omise #3210022); a client-side JWT/SSO signing secret in a source map allows impersonation (Trint #638635); a 404 page listing internal JS bundles holding an API token (Semrush #1218754); TOTP seed returned in an account API defeats 2FA for a session thief (Algolia #1276373).
- **Tracking-pixel and remote-image proxy bypasses.** `srcset` with leading commas, `<picture>`, `DOCTYPE SYSTEM` URL, `html manifest` (Hey #1021885); SVG `<feImage href>`, CSS `list-style-image`/`background-image` and `\0026quot;` escapes past mail sanitisers (Roundcube/Nextcloud #3486747, #1215251, #3443563). Private links in report bodies leak to analytics via query strings (#269479, #280770).
- **Cross-site side channels.** Resource Timing on `<img>` of JSON endpoints separates 400 from 200/500 and shows login state (HackerOne #350432); XS-leak on search URLs that change on zero results leaks protected content (Twitter #491473); images shared privately load only for the recipient (LeakyImages, #329957); service workers or scripts that depend on the logged-in user and are fetchable cross-site identify visitors (Badoo #139192); padding and GZIP length effects (#29835).
- **Salesforce Experience Cloud.** Self-register, then POST `/s/sfsites/aura` `getItems` on Contact/Account/AccountContactRelation; ids are sequential (DoD #2294930; GSA lightning endpoint). Check guest and self-registered profiles on every `*.force.com`/`/s/` site.
- **Reused identity.** A new user created with the id of a deleted user inherits external storage and shares (Nextcloud #549831); a renamed or unclaimed namespace serves old project exports (GitLab #195058); a revoked API token or removed account still reads reports (MoPub #399174); the removed-membership replay noted above.
- **Staff role pivots.** A staff user with only the `apps` permission fetched an embedded analytics token through the app-installation GraphQL and read store reports (Shopify #901775); no-permission staff reached POS PINs and private data via GraphQL (#1091303, #417170); unauthenticated shop-parameter pages return merchant internal emails (shopify-data-exporter #1605962).
- **Unauthenticated app APIs behind a WAF.** Routes beside an authenticated bot webhook (`/api/sessions`, `/history`) were open; a WAF body rule was bypassed with two `Content-Type` headers (WAF read the last, the app the first) (Essity #4020767, misconfiguration). Mapping a route table of the app and testing each route without auth is cheaper than guessing.
- **Not paid, avoid reporting.** Server/nginx/Apache versions, `robots.txt`, `.htaccess` readable, full-path errors, WordPress version and `/wp-json/wp/v2/users` author lists, missing SPF/CAA/cookie flags, weak ciphers, `.mailmap`, Jira `QueryComponent!Default.jspa` or `user/picker` on their own (low or $0 unless they list real PII), and library-level curl/HSTS edge cases in this class.
