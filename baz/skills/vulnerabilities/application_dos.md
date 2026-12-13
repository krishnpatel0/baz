---
name: application_dos
description: Application-level denial of service that programs pay for — cache-poisoned DoS, ReDoS in validators and parsers, decompression and pixel bombs, oversized stored fields, query amplification — proved with one request and a cache-buster, never with load
---

# Application-Level Denial of Service

Programs exclude volumetric DoS and pay for **application** DoS: one cheap
request that makes the application spend disproportionate work, or one write
that breaks a page for everyone. ~570 disclosed reports carry this class; the
paid ones share two traits: a single attacker action with outsized effect, and
a proof that never actually took the service down.

**Never flood.** Proof is one request (or a handful) whose cost scales with
input you control, measured; or a cache entry poisoned under a cache-buster
key nobody else requests. Stop at the measurement.

## Attack surface

| Where | Why it is expensive |
|---|---|
| Responses cached by a CDN/reverse proxy | one poisoned entry is served to every user (CPDoS) |
| Validators and parsers fed user input (colour codes, emails, dates, URLs, Markdown, XML, user-agent, `If-Modified-Since`) | catastrophic regex backtracking, quadratic parsers |
| Image/video/archive processing | pixel floods, decompression bombs, deep nesting |
| Fields rendered on many pages (names, titles, filenames, bios) | one oversized value slows or breaks every page and API that embeds it |
| GraphQL / batch APIs | aliases, batching, deep nesting, circular fragments multiply work |
| Search, export, report generation | unbounded ranges, wildcard queries, huge page sizes |
| SSO / org-level identifiers | registering a colliding identifier can lock a whole organisation out |

## Detection — probe and signal

| Probe | Vulnerable signal |
|---|---|
| Cache poisoning headers (`X-Forwarded-Host: host:1337`, `X-Forwarded-Port: 1`, `X-Forwarded-Scheme: http`, `X-HTTP-Method-Override`, oversized header, invalid `Origin` reflected into `Access-Control-Allow-Origin`) **with a cache-buster parameter** | the next clean request to the same busted URL returns the broken response (redirect loop, wrong port, error, missing CORS) and `X-Cache: hit`/`Age` grows |
| Increasing input length against a regex-validated field (`#` + `0`*N + `c0ffee`, `a`*N + `!`, nested `(((`) | response time grows super-linearly: 1k → 10 ms, 10k → 1 s, 20k → 4 s |
| Header parsed by the framework (`If-Modified-Since`, `Accept-Language`, `Range` with many ranges) | same super-linear timing on one request |
| Image with tiny file size and huge declared dimensions (e.g. 0xfafa × 0xfafa) | upload times out / 5xx while a normal image is fine |
| Archive whose expanded size or nesting is far larger than the upload | extraction never completes, worker error |
| Very long value in a field rendered elsewhere | other pages that render it slow down or fail (measure one of them, then restore the value) |
| GraphQL alias/batch of N identical expensive fields | latency scales with N; no query-cost limit error |

Measure with three to four input sizes and plot the curve in the report; one
slow request is noise, a curve is evidence.

## Proof standard

- Show cost scaling: a table of input size → response time from **single**
  requests, plus the normal baseline.
- For cache-poisoned DoS: the poisoned request with a unique cache-buster,
  then a clean request to the same URL returning the broken response with a
  cache-hit header. Never poison an un-busted, real URL.
- For stored oversized fields: show one affected page, then remove the value.
- State the realistic impact: which users or pages, for how long (cache TTL).

## Anti-patterns

- Sending many requests to "show" impact, or poisoning real cache keys.
- Reporting rate-limit absence as DoS.
- ReDoS in a library you only found in a dependency list, with no reachable input.
- "Long input causes 413/400" — that is the control working.
- Crashes of your own client or browser.

## Tells from disclosed reports

### Cache-poisoned DoS (CPDoS)

- **Invalid or odd headers that make the origin error, which the CDN then caches.** Try an invalid `Transfer-Encoding`, `X-Forwarded-Port: 123`, `X-Forwarded-Host: host:123`, `X-Forwarded-Scheme: http`, `X-HTTP-Method-Override: HEAD`, or a `Host` with a port, always on a cache-busted static JS/CSS path. The 501, self-redirect, wrong-port redirect or empty body gets cached for everyone (PayPal, $9700; HackerOne, $2500; GitLab #1160407, #1181946).
- **Auth headers sent to a storage origin behind a CDN.** `Authorization: SharedKeyLite x` made Azure blob return a 403 that Cloudflare cached on the asset (Exodus #1173153). Reflected `Origin` into `Access-Control-Allow-Origin` that gets cached breaks every cross-origin consumer (Automattic #591302).
- **Reflected parameter amplification in cached scripts.** A `%00` or long value (multibyte UTF-8 expands to 12 encoded bytes each, which beats a 1024-char limit) or repeated `for[]=` array keys produced generated URIs the server then rejected (Greenhouse #350847, #326639).
- **Cookie bombs.** Anything that writes attacker text into `Set-Cookie` (`consumer_key`, `location.hash`, a create-user param) lets you add `; Domain=.site; Max-Age=...` or `%0d%0a`, and a cookie jar over ~8KB makes every request return 431/504 for that victim (X #57356, #583819; Automattic #1005421). On a shared user-content parent domain (`*.gitlab.io`), 99 cookies of 4000 bytes with `Domain=.parent` kills all sibling sites (GitLab #221041). `escape()` tripling `,` into `%2C` also inflates cookies (#861521).
- **Sticky 500 via array-typed params stored in the session.** `?preview_theme_id[]=x` persisted in a cookie and 500'd every later page for that user (Shopify #55716).

### Stored poison that breaks pages for other users

- **Oversized or odd values in fields that get embedded everywhere.** A 3MB profile-picture filename shown in every GraphQL response (#764434), whitespace/`+`/`%0d%0a` in an avatar filename raising an ActiveStorage exception on each page (#713407), a long name crashing the Android app (Basecamp, $1000), a long string in a hashtag that lands on trending feeds (Reddit #1237428). Look for per-field limits that exist in the web form but not the API (X #819088, Discourse drafts 800k chars).
- **Out-of-enum or wrong-type values in JSON.** `message[]` or `null` where a string is expected (H1 #38232), a role id that does not exist (#7921), `deleted_at` greater than `created_at` (Mattermost #1253732), a NUL as a DM `reaction_key` that crashes iOS persistently (X #784676), a bad `redirect_uri` scheme (`shit:google.com`) that breaks the installed-apps page (Shopify #72793). Think of every stored value that another user's client must render.
- **Self-embedding objects.** An object that includes its own ID (`{W1}`, a countdown embedding itself, a dashboard panel with itself) makes the page never load; embedded in a feed it kills the home page (Phabricator #1563142, #85011).
- **Content-type swap after upload.** Upload a PNG, then change type to `image/svg+xml` with an SVG body: the post sticks in "processing" and the GraphQL unhandled type breaks followers' feeds (Reddit #996041).
- **Markdown/render pipelines.** `![l` repeated 100k to 350k times (cmark-gfm autolink, GitLab preview and `move_issue` rewriter: #1543718, #1543584, GitHub #1619604), 50k relative-link segments (#557154), nested `[[[[...][l]]` (H1 #1138668), `[a](&#65534;(&#41;)` invalid entities (FetLife #1176794), Mermaid/KaTeX payloads (GitLab #470067, #549040) and the Mermaid per-block limit bypassed by 100 blocks (#670572). Test the preview endpoint, and also any secondary action (move, clone, export) that reprocesses stored text.
- **Client-side crashes from stored text.** `http://twitter.com:627732462` or a bad `%xx` in a tweet crashed the mobile app (X #903740, #500686), DOM clobbering via `<img name=adoptNode>` crashed Slack posts (#1077136). Pay-worthy only when other users are hit.

### ReDoS and algorithmic cost

- **Validators with nested quantifiers on short fields.** Hex colour `#`+`0`*50000+`c0ffee` (GitLab #511381), `^(a+)+$` in a user-supplied OIDC policy (RubyGems #3542546), rouge lexer picked by the code-fence language (GitLab #1283484), device-detector User-Agent (CVE-2022-4131), a 33-byte nested-paren query on Weblate's `?q=` that held a global lock for 52 s (#3898281).
- **User-supplied regex or search text compiled by the backend.** GraphQL `search(q:)` fed to a regex (CS Money #1000567), Rust `(?:){64}{64}{64}` (IBB), `locale` treated as a regex. Send `(a+)+$`-style input and a nested repetition to every search/filter box.
- **Framework parsers reachable via headers.** `If-Modified-Since` into `Time.rfc2822` (Rack::ConditionalGet, IBB $4000), `Accept`, `Content-Type`, `Cookie`, `Range` (Apache `Range: bytes=0-,5-0,5-1,...`), multipart boundary/Content-Disposition. Check the server's framework version first (Rails/Rack on Ruby < 3.2 are the ReDoS-prone ones).
- **Big exponents and numerals.** `1e1000000` in a numeric field (Django floatformat, Rails `number_to_currency "11288E822220222"`), a 1,000,000-digit `base_bounty` (H1 #63865, 76 s), `Rational("2e-9942067")`, loop counts like `grace_blocks=2^64-1` (Monero), `page=999999999` (Flickr #1916400), `setPerPage=1e17` (Revive #3413890), enumerated `size=` params to a resizer (Gratipay #247700), huge date ranges (Mapbox #136221).
- **Parser recursion.** Deep nesting kills native parsers: nested GeoJSON `GeometryCollection` crashes mysqld (MariaDB #3769676), nested JSON in a JSON-RPC body (Monero #390499), `nested[a][b][c]...` params (Rails #42797), libsass `((((` , a Node app's JSON larger than the V8 string limit (Fastify). Try depth 1k, 10k, 100k once.
- **Hash-collision and Unicode.** Snudown reference names (Reddit #1341957), combining characters (`ก็็็▌▓` repeated, Roblox), `¾`×1M under NFKC on Windows (Django), Python/expat colliding keys.
- **JSON-RPC batch arrays and debug methods.** One unauthenticated batch deadlocked a node (Monero #3307874); `evm_reset`-style debug methods left enabled (Rootstock). Count parameters (`outs_count`, `amounts` lists) that the server trusts for allocation.

### Uploads and media

- **Pixel flood and frame bombs.** 5KB PNG with 0xfafa × 0xfafa dimensions (lottapixel; H1 #390, CS Money #970760), GIF of 40k 1×1 frames (Paperclip, #400), a PNG with a 50MB zTXt chunk compressed to <1MB (#454), huge GIF/PNG dimensions needing GBs (Mattermost #1620170, 4032×3024 avatar pegging php-fpm in Nextcloud). Try every upload endpoint that resizes, including support chat attachments and avatars.
- **Native image bugs reached by uploads.** PHP GD GIF infinite loop (CVE-2018-5711, IBB $500), EXIF TIFF SRATIONAL divide by zero (`exif_read_data`), ImageMagick/jimp handling of crafted files. A `500` or worker timeout on only the crafted file is your signal; never repeat it.
- **Size checks that trust `Content-Length`.** A request with no `Content-Length` (chunked) bypasses the check and the server reads the whole file (Gratipay #203388); a 50MB value under nginx's default limit crashed Mattermost auto-response and playbook templates. Report only with a measured, small size delta and the missing limit, as "no size check" on its own is routinely closed.
- **Slow responses from user-supplied URLs.** Image proxies, link unfurlers, webhooks and importers fetch attacker servers: no read timeout on a slow drip, no cap on chunked bodies, redirect following, and a random query to bypass the CDN (Camo, Chaturbate #507525). Hostile responses win bounties: a 1MB reply made GitLab's GitHub importer use 250MB (#2499070), a long response header hit a Ruby net/http ReDoS and pinned Sidekiq at 100% CPU (#1531958), `Content-Encoding: gzip,gzip,...` repeated chains (curl CVE-2022-32206), brotli always decoded by Node fetch.
- **Import features pointing at a hostile server.** GitHub Enterprise URL, IMAP host (`{1234567890}` literal), MySQL host (huge field counts in handshake), repo import with ~1000 nested directories (Weblate RecursionError), a translation file of 128MB. All are DoS with only a rogue host you control.

### Process-killing input on Node, Ruby and Python apps

- **One bad request kills a single-process server with no supervisor.** `Content-Type: constructor` on Fastify (#1715536), `__proto__` header name with `req.headersDistinct` (Node #3560402), field name `__proto__` in fastify-multipart, a path like `//^/..` that makes `new URL()` throw in fastify-static (#1361804), an unhandled OAuth authorize error (Gitter), a JSON number where a string is expected into `Buffer(n)` (memjs, proxy agents). Send `constructor`, `__proto__`, `toString` as header values, field names and type-confused JSON, then check whether the next request still answers.
- **Protocol-level server CVEs worth a version check.** HTTP/2 CONTINUATION flood, Node chunk-extension (CVE-2024-22019), Tomcat h2, nginx HTTP/3 crashes (CVE-2024-31079, 35200), Apache mod_proxy null deref (CVE-2024-38477). Fingerprint the version and report only with a vendor-confirmed match and no live exploitation.
- **Throttles and notifications that cost the server.** A brute-force guard that `sleep`s 30 s per request holds a PHP worker (Nextcloud #812754); sending to bouncing addresses via invites risked SES suspension (H1 #823915); unbounded label cardinality in metrics from unauth paths. Show the cost on one request.

### What did not pay

- Password with no maximum length, `xmlrpc.php` enabled, a 500 from a long username, XFF-based rate-limit bypass filed as DoS, `load-scripts.php?load[]=` (WordPress, CVE-2018-6389), "no size check on upload" with no measured effect (Uzbey #19532), SMS/email flood without a cost to the platform. These came back as informative or with no bounty.
- Memory-corruption fuzzing findings in native libraries (curl, PHP internals, VLC, tcpdump) pay through Internet Bug Bounty, not through a web app test; treat them as out of reach unless you can feed the parser from a web upload.
