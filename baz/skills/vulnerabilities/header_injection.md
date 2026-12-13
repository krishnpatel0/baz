---
name: header-injection
description: HTTP header injection testing covering CRLF / response splitting, cache poisoning, Host-header confusion, cookie fixation, and proxy / forwarding header smuggling
---

# HTTP Header Injection

Header injection turns user input into protocol-level control: response splitting, cache poisoning, session fixation, authentication bypass, and downstream parser confusion can trace back to a server-controlled header value that was not normalized. The bug usually lives in middle layers — frameworks that copy a request value into a response header, proxies that trust forwarded headers, caches keyed on something the attacker influences. Impact depends on which downstream component consumes the injected field and how.

## Attack Surface

**Input shapes that reach headers**
- Query/body/path values echoed into `Set-Cookie`, `Location`, `Content-Type`, `Content-Disposition`, `Link`, custom `X-*`
- Request headers re-emitted into responses (Referer, User-Agent, X-Forwarded-*, custom correlation IDs)
- Webhook / callback flows where the server constructs outbound requests using user-supplied URLs (Host, Referer)
- Outbound email headers (To/From/Subject) populated from user input

**Code patterns that enable injection**
- Direct concatenation of user input into header values without CR/LF stripping
- Frameworks that accept header values as strings and serialize verbatim (no normalization)
- Proxy chains trusting `X-Forwarded-*` / `Forwarded` / `X-Real-IP` set by an upstream that anyone can spoof
- `X-HTTP-Method-Override` and similar method-shaping headers respected past auth layers

**Transports and parser layers**
- HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3 each parse framing differently
- CDN / reverse proxy → application server (where each side may disagree on framing)
- Chunked transfer encoding boundaries and multipart/form-data delimiters

## High-Value Targets

- Password-reset and account-recovery flows (Host header determines the link sent to the user)
- OAuth / SSO redirect endpoints (`Location`, `redirect_uri` echoes)
- Auth gateways that trust `X-Forwarded-For` / `X-Real-IP` for IP allowlists or rate limits
- CDN / WAF caches (poisoning a public cache with a per-user response)
- Multi-tenant routing keyed on Host or `X-Tenant-Id`
- File-download endpoints (`Content-Disposition` filename derived from user input)
- Outbound notification / email systems where user input lands in the message header

## Reconnaissance

### Header Inventory

- Enumerate every response header that varies with input — flip query / body / cookie values and diff `Set-Cookie`, `Location`, `Content-Type`, `Content-Disposition`, `ETag`, `Vary`, custom `X-*`
- For each varying header, identify the source field (user-controlled vs. server-derived)
- Look for request headers reflected into responses (Referer in error pages, User-Agent in correlation IDs, X-Forwarded-Host echoed back)

### CR/LF and Whitespace Variants

- Bare LF (`%0a`), bare CR (`%0d`), CRLF (`%0d%0a`)
- Double encoding (`%250d%250a`) for WAFs that decode once
- Overlong UTF-8 of CR/LF (`%c0%8d`, `%c0%8a`) — invalid per spec but accepted by some parsers
- Unicode line/paragraph separators (`%e2%80%a8` U+2028, `%e2%80%a9` U+2029) — sometimes folded to LF by intermediaries
- Tab (`%09`) — RFC 7230 allows tabs in field values, useful for sneaking past simple `\s+` filters
- Null byte (`%00`) — can truncate the header value in some parsers

### Parser and Server Fingerprinting

- `Server`, `Via`, `X-Powered-By`, `X-AspNet-Version`, `X-Served-By`, `CF-Ray`, `X-Amzn-RequestId` reveal the stack
- `Vary`, `Age`, `X-Cache`, `CF-Cache-Status` reveal caching layer and key composition
- Same payload over HTTP/1.1 vs HTTP/2 vs chunked — diff status, headers, body length to map parsing differences
- Compare `Host` and `X-Forwarded-Host` precedence: send both with different values and observe which wins in redirects, links, log entries

## Key Vulnerabilities

### CRLF Response Splitting

Inject `\r\n\r\n` to terminate the current response and prepend a second attacker-controlled response. Cache or downstream proxy may key on the first response and serve the second to other users.

```
GET /redirect?to=foo%0d%0aSet-Cookie:%20admin=1%0d%0a%0d%0a<html>poisoned</html> HTTP/1.1
```

Request smuggling is a separate request-boundary vulnerability involving disagreement between two HTTP parsers, not simply response header injection at the request layer. Load `http_request_smuggling` when conflicting lengths, transfer coding, HTTP/2 downgrades, or connection desynchronization are in scope.

### Cache Poisoning

- **Unkeyed input → keyed response**: input that influences the response body but not the cache key (an `X-Forwarded-Host` echoed in a link, an unkeyed query parameter reflected in HTML)
- **`Vary` manipulation**: inject a `Vary` header to over-fragment the cache (DoS-flavored) or under-fragment it (cross-user serving)
- **`X-Forwarded-Proto` / `X-Forwarded-Host` poisoning**: backend uses these to build canonical URLs in the response; CDN caches the response with attacker-controlled links
- **`Cache-Control` injection**: flip `private` to `public` (or vice versa) to change cache eligibility; inject `max-age=999999` for persistent poisoning, or `max-age=0` / `no-cache` to flush — `Age` is generated by the cache itself and isn't a freshness control, don't bother with it
- **Web cache deception**: trick the cache into storing an authenticated response at a public-looking URL (`/account/profile.css`) by appending a cacheable extension

### Host Header Confusion

Backends often trust `Host` (or `X-Forwarded-Host`) when constructing absolute URLs — password reset emails, OAuth `redirect_uri`, canonical link tags. Sending a forged Host produces a reset link pointing at attacker-controlled infrastructure that still carries the victim's reset token.

```
POST /password-reset HTTP/1.1
Host: attacker.tld
```

Also test: precedence between `Host` and `X-Forwarded-Host`, IPv6 bracketing (`Host: [::1]:80`), trailing dot (`Host: example.com.`), and port confusion (`Host: example.com:@attacker.tld`).

### Cookie / Set-Cookie Manipulation

- Inject `Domain=.example.com` or `Path=/` to widen scope of an attacker-set cookie
- Inject `SameSite=None; Secure` to allow cross-site inclusion
- Inject `Max-Age=999999999` for persistence, or `Max-Age=-1` to nuke the victim's session
- Inject a cookie with the same name as a real session cookie — precedence rules let a same-domain attacker shadow it (cookie tossing)
- Reflected cookie XSS: if a cookie value is later rendered unescaped in HTML, the injection point is the header but the sink is the page

### Proxy and Forwarding Header Spoofing

The `X-Forwarded-*` family is informational — there is no protocol guarantee about who set them. Any application that trusts them past the boundary it controls is exploitable.

- `X-Forwarded-For: 127.0.0.1` to bypass IP allowlists or rate limits keyed on client IP
- `X-Forwarded-Proto: https` to satisfy "HTTPS-only" checks while still using HTTP
- `X-Forwarded-Host: attacker.tld` for the Host-confusion variants above
- `X-Real-IP`, `Client-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Forwarded` (RFC 7239) — same trust class under different conventions; select evidence-supported variants for the observed proxy/CDN stack
- `X-Original-URL` / `X-Rewrite-URL` (IIS, ASP.NET) — server-side URL rewriting after auth check, classic admin-panel auth bypass

### Content-Type / Encoding Confusion

- Inject `Content-Type: text/html` into an endpoint that returned JSON; browsers may sniff and render → XSS
- Inject `Content-Disposition: inline` to switch a download into in-page rendering
- *Absence* of `X-Content-Type-Options: nosniff` is what enables the sniffing attacks above; the header is a hardening control, not an attack surface — but if a server sets it inconsistently across endpoints, target the ones that don't
- Compare MIME validators with browser parsing of duplicate or comma-joined `Content-Type` values. Record first/last valid member behavior and invalid-parameter recovery for each consumer.

### Internal Redirect and Handler Confusion

- Determine whether CGI/FastCGI/WSGI-style response headers can trigger an internal redirect instead of an external response.
- Trace which request fields survive the redirect: content type, handler, method, authorization result, path, and environment.
- Test whether response metadata is reused as an internal handler, proxy target, template type, or interpreter selection.
- Compare direct access controls with the internally dispatched resource. A protected URL may be unreachable directly while the same handler is invokable through a clean internal redirect.
- Treat CRLF injection and response-controlling SSRF as possible inputs to this chain, then validate handler selection before using a privileged handler.

### XSS via Response Headers

- `Location: javascript:alert(1)` if redirect target is reflected unescaped (browsers usually block, but some legacy clients and Electron-style hosts don't)
- `Location: data:text/html,<script>alert(1)</script>` — same caveat
- `Refresh: 0; url=javascript:alert(1)` — the legacy `Refresh` header is a JavaScript-free meta-refresh equivalent
- Reflected request header XSS: `Referer` echoed into a custom error page, `User-Agent` echoed into a debug header — combine CRLF injection with a body-injection sink

### Open Redirect via Headers

- `Location` is the obvious one
- `Refresh: 0; url=https://attacker.tld` — bypasses some `Location`-only filters
- `Link: <https://attacker.tld>; rel="canonical"` — usually informational but consumed by SEO tooling and some clients
- `X-Accel-Redirect: /internal/file` (Nginx) — if user input reaches this, internal-only files become accessible

### HTTP/2 Pseudo-Header and Frame Confusion

- HTTP/2 splits headers into pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`) and regular fields. Servers downgrading to HTTP/1.1 sometimes mishandle pseudo-header values, enabling smuggling across the H2 → H1 boundary.
- HTTP/2 lowercases header names; an upstream H1 filter that's case-sensitive may miss a lowercase variant that the H2 backend then accepts.
- HEADERS / CONTINUATION frame splitting: payload spans frames, intermediaries differ on whether they reassemble before applying filters.

## Bypass Techniques

**Encoding**
- URL-encode (`%0d%0a`) and double-encode (`%250d%250a`) for WAFs that decode the wrong number of times
- Mix encodings within one payload: `%0d%0A`, `%0D\n`, alternating case
- Newline-equivalent Unicode: U+2028 / U+2029 (sometimes folded to LF), overlong UTF-8 of CR/LF

**Header normalization edges**
- Leading / trailing whitespace and tabs in header names and values
- Header folding (obs-fold per RFC 7230 — formally obsolete, but some parsers still accept continuation lines starting with whitespace)
- Duplicate headers — RFC says join with `,`; in practice servers pick first, last, or differ from the proxy in front of them

**Method and method-override**
- `X-HTTP-Method-Override: PUT` (and `X-Method-Override`, `X-HTTP-Method`) to reach state-changing handlers when the framework consults the override before applying method-based authorization
- Effective from server-side or non-browser clients (curl, internal tooling, server-to-server proxies); from a browser the header is non-safelisted and triggers a CORS preflight, so it isn't a CSRF primitive on its own

**Header name games**
- Case mangling for filters that key off exact casing
- Null byte truncation in header name (`X-Forwarded-For\x00Evil`) on parsers that stop at NUL

## Testing Methodology

1. **Inventory varying headers** — enumerate every response header whose value moves with input
2. **Probe CR/LF normalization** — inject `%0d%0a` (and the encoding variants) into each varying header source; observe whether the second line lands as a real header
3. **Test Host / X-Forwarded-Host** — submit a password-reset or any link-generating flow with attacker-controlled Host; confirm the link in the response or follow-up email
4. **Probe forwarding headers** — spoof `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` against IP-restricted endpoints (admin, rate-limited)
5. **Test cache key / response content split** — find inputs that change the body but not the cache key; confirm a second request from a different session sees the poisoned response
6. **Test method override** — `X-HTTP-Method-Override` paired with state-changing endpoints reachable via POST or GET
7. **Route framing discrepancies** — if evidence indicates request-boundary disagreement, switch to `http_request_smuggling`
8. **Cross-protocol** — replay payloads over HTTP/1.1 and HTTP/2; diff behavior
9. **Trace internal reprocessing** — where response headers can cause subrequests/internal redirects, diff retained fields and final handler selection


## False Positives

- Headers that vary by input but are correctly keyed in the cache (intentional personalization, Vary set correctly)
- `X-Forwarded-*` reflected back but only used for logging — not a security boundary, may not be exploitable
- Browsers blocking `Location: javascript:` or `Location: data:` — capability exists in the protocol but most modern browsers refuse to navigate
- CRLF appearing in response headers but stripped by an outer proxy before reaching any client or cache


## Pro Tips

1. The fastest win is usually Host / `X-Forwarded-Host` in a password-reset or OAuth flow — try first, costs one request
2. For cache poisoning, find the *unkeyed* input first (header that influences body but not cache key); the rest follows
3. `X-HTTP-Method-Override` is high-yield against backends that route on it before checking method-based auth — most useful from server-side / non-browser callers (it triggers CORS preflight in a browser, so not a CSRF primitive)
4. If a header test exposes message-boundary disagreement, switch to the dedicated request-smuggling workflow and identify the proxy → backend pair
5. `X-Original-URL` / `X-Rewrite-URL` against IIS / ASP.NET admin endpoints is still a high-yield bypass
6. Before claiming a CRLF win, verify the second line landed as a real header in the cache or downstream consumer — many servers strip CRLF silently
7. Outbound email flows are a separate but related surface — user input flowing into SMTP headers (To, Cc, Subject, Reply-To) is its own injection class with the same root cause

## Probe → signal (quick)

| Probe | Vulnerable signal |
|---|---|
| `Host: attacker.tld` (and `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `Forwarded: host=`) on password reset, email verification, invite, absolute-link pages | links/emails/redirects built with `attacker.tld` — reset token poisoning (`account_takeover`) |
| Duplicate `Host` headers, absolute-URI request line `GET https://target/ HTTP/1.1` + `Host: attacker` | routing vs link-building disagree |
| Host on a cacheable page | poisoned cached response (`cache_poisoning`) |
| `%0d%0aSet-Cookie:%20baz=1` in redirect params / header-reflected values | injected header in the response (CRLF) |
| `%0d%0a%0d%0a<script>...` | response splitting → XSS |
| Unicode newlines (`%E5%98%8A%E5%98%8D` = U+560A/U+560D) on Node/Java servers that downcast to Latin-1 | CRLF via encoding |
| Email headers: `name%0aBcc: you@yours` in contact/invite forms | extra recipients (SMTP header injection) |

## Real-world patterns

`search_disclosed_reports(query="host header password reset")`, `query="crlf injection"`:

- Concrete CMS #226659 — password reset link hijacking via Host header poisoning.
- Shopify #1096609 — Host header cache poisoning causing DoS ($2,900); #2279572 — header injection in pitchfork + Rack 3.
- Internet Bug Bounty #590020 — CRLF injection in Python's urllib.
- Aiven #1200647 — Grafana RCE via SMTP server parameter injection ($5,000).

## Proof standard (Baz)

- Host poisoning: the email your second account received with the attacker-host link (screenshot/raw), or your listener receiving the token.
- CRLF: raw response headers showing your injected header/body.
- Forwarding-header trust: the same request denied without the header and allowed with it.
- Cache poisoning: a clean fetch of a cache-busted URL serving your marker (`cache_poisoning`). A transient anomaly with no durable artifact (email, cached response, session change) is not a finding.

## Triage reality

- Rejected: Host reflected in a page with no security effect, CRLF in a header the browser never sees, SMTP injection without delivery proof.
- Paid: reset-token theft, cache poisoning of shared pages, response splitting to XSS.

## Tells from disclosed reports
- **Library CRLF mostly pays $0 unless the sink is server-facing.** About half the reports in this class are curl/libcurl option CRLF where the input is app-controlled and documented; they were closed. Paid cases are where a library failed to reject a value documented as single-line (Python urllib $1000, undici $600, Apache CVEs $500-$2,600) or where a web endpoint reflects the value. Prove a reachable remote input before reporting.
- **Config-file injection via a settings field is RCE.** Aiven #1200647 ($5,000): a newline in the SMTP password setting wrote an INI section (`[plugin.grafana-image-renderer]` with `rendering_args=--renderer-cmd-prefix=bash -c ...`) into Grafana's config. Test every managed-service settings field that lands in a config file with `\n[section]\nkey=value`. ownCloud #1054282 did the same with the LDAP password field for SMTP/Redis smuggling (other fields were validated, password was not).
- **Email and iCal header injection.** Nextcloud appointment booking #1509216 passed PHP's email validator with a quoted local part (`"\">\r\nEHLO a\r\nRCPT TO:<a@a.com>\"@b.com"`) and echoed the SMTP error, so it was non-blind; ORGANIZER `mailto:` newline in iCal (#1516377). Look for server error text that reveals the injected session.
- **CRLF in the URL path reflected into a header.** OpenVPN-AS `/__session_start__/%0aSet-Cookie:x` (CVE-2017-5868, bare LF), Apache redirects `/advanced%0D%0ASet-Cookie:test2=test;domain=.X` (DoD #245485), Starbucks path into `Link` (#192749, #858650). Send path segments and POST endpoints too, over `--http1.1`, not only query params.
- **Turn splitting into stored XSS via cache.** Starbucks #192749: `/%0d%0aContent-Length:35%0d%0aX-XSS-Protection:0%0d%0a%0d%0a23%0d%0a<svg onload=...>%0d%0a0%0d%0a/%2e%2e` injected a Content-Length, chunked body and XSS payload that the CDN cached (X-Cache HIT) and served to browsers. Confirm the HIT on a clean fetch.
- **Filter evasion with unusual control characters.** `%0d%0a%09header:value` (tab after CRLF, obs-fold, unbounce #217058), `%0c` or `%08...%0c` where `%0d%0a` is blocked (SAP ICF logoff `redirecturl`, #2861797), bare `\n` only (nginx blocks lone `\r` but passes `\n` and `\r\n`, Rack 3 plus pitchfork array header values, Shopify $800 #2279572), encoded `?` (`%3f`) in Apache rewrite rules (#490997).
- **Error-redirect paths skip validation.** Bugzilla `oauth/authorize?redirect_uri=%0d%0axxx:something` injected a header with no client_id needed ($200, #2147132); Airbnb m.airbnb.com redirect CRLF worked in IE only ($2500, #197279). Probe error and reject branches of OAuth and login redirects.
- **CGI-style header injection can change status.** Ruby CGI `Location` with `\r\nStatus: 500\r\n\r\n<script>` made browsers ignore the redirect and render the body (#1204695). Cookie name/path values accepting `;` allowed attribute injection (`path=/; samesite=none`).
- **Node-specific splitting.** `http.get` with unicode chars whose low byte is CR or LF (`\u010D\u010A`, Latin-1 truncation, #409943) and `url.parse` hostname with embedded `\n\r` bypassing an allowlist (#771596). Ruby Net::HTTP header name with CRLF reached Redis (#1718757). Squid accepted whitespace before the colon in `\x0b`, `\f`, `\r` forms for splitting (#758445).
- **Header overflow regenerates the response.** Reflecting a parameter into a header with about 7000 or more bytes made the server drop its own response and build a new one that carried the injected header (Twitter #53843). Try oversized reflected values when plain CRLF is filtered.
- **Cookies set from HTML or data URLs.** A `<meta http-equiv="Set-Cookie" ...>` inside an SVG `foreignObject` served as a `data:image/svg+xml` image URL set an arbitrary cookie (kitcrm #213991). Test any place that renders attacker markup in the page origin for header-equivalent meta tags.
- **Log injection and log delimiters.** An extra delimiter in the Authorization username made nginx's access-log line unparseable so ingestion dropped it (HackerOne #447488), and escape sequences in the HTTP method corrupted Rack CommonLogger output (#1411867). Low severity unless the log is a security or audit trail you can blind.
- **Trimmed-filename and control-char checks.** Nextcloud's trimmed filename check let leading/trailing control chars through (#1402249); Twitter `%0d` between two URLs in a tweet showed a misleading link (#712979). Test non-printing characters at the edges of every validated string.
