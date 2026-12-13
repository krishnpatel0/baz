---
name: cache_poisoning
description: Web cache poisoning (unkeyed headers and parameters, fat GET, normalisation) and cache deception (path confusion that caches another user's response), proved without harming real users
---

# Cache Poisoning & Deception

> Caches sit between you and the user. Poisoning changes what they receive;
> deception makes the cache serve *your* request's response to *them*. Both are
> high-severity because the victim never triggers anything.

## The model

```
request ──► cache ──► origin
              │
              └── key = (path [+ selected headers])
```

The cache decides what to key on. Anything that *influences the response* but is
*not in the key* is poisonable. That single sentence is the whole discipline.

## Phase 1 — learn the cache's key

**Every probe carries a cache-buster** (`?cb=<random>` on the URL, or a keyed
header such as `Origin`/`Accept-Language` the cache varies on) so only you can
ever receive what you poison. Confirm the buster is keyed first: two requests
with different `cb` values must both be `MISS`.

Send the same request twice and diff, then vary one thing at a time:

| Probe | Meaning |
|---|---|
| `X-Forwarded-Host: <attacker>` | response links/assets rewrite → HFH poisons |
| `X-Forwarded-Scheme: http` | redirects generated from scheme |
| `X-Original-URL: /admin` | routing overrides — itself an auth bypass |
| `X-Rewrite-URL: /admin` | same, some stacks |
| `X-Forwarded-For: <x>` | reflected into responses or keys |
| `X-Host`, `X-HTTP-Host-Override` | alternate host headers |
| `Forwarded: for=...;host=...` | RFC 7239 form |
| second `Host:` header | some stacks take the last |
| absolute URI in the request line | `GET http://evil/ HTTP/1.1` |
| `:path` pseudo-header (HTTP/2) | prefix-override attacks |

Unkeyed-but-reflected headers are the surface. `Param Miner` (Burp) automates
header/param discovery; `arjun` finds unkeyed parameters.

### Unkeyed parameters

Same idea for query parameters: `?utm_content=<x>` reflected but not keyed. If
the reflection lands in the cached response, the parameter poisons.

## Phase 2 — poisoning patterns

| Pattern | Mechanism | Payload shape |
|---|---|---|
| Host header injection | unkeyed host → generated links | `X-Forwarded-Host: evil.tld` then victim gets `src=//evil.tld/x.js` |
| Fat GET | body on a GET is cached for the URL | `GET /page HTTP/1.1\r\nContent-Length: 25\r\n\r\ncallback=evil()` |
| Header-based XSS | unkeyed header reflected uncoded | `X-Forwarded-For: <script>...` |
| Cache key injection | delimiter confusion in keys | `?utm_content=x&::param=y` shapes |
| Web cache deception | victim's authenticated response cached under an attacker-chosen path | see below |
| Resource overwrite | two URLs map to one key | `//evil.tld//` normalization differences |

### Web cache deception (WCD)

The victim fetches a URL that the app serves *authenticated* but the cache treats
as a static asset:

```
attacker sends victim: https://target/account/settings/nonexistent.css
app returns the authenticated settings page
cache keys /account/settings/nonexistent.css and stores it
attacker fetches the same URL -> reads the victim's page
```

Detection: send the crafted URL as an authenticated user, then fetch it
unauthenticated. If the second fetch returns account content, the cache keys on
path and ignores auth.

Variants that trigger caching when `.css` alone does not:

```
/account/settings;.css      (semicolon — Java stacks)
/account/settings%0a.css    (newline)
/account/settings?.css      (query; some caches key whole URI)
/.css/account/settings      (prefix)
```

Delimiter discrepancies — the origin stops reading the path at a character the
cache does not treat as a delimiter. Try each between the path and `.js`/`.css`:
`;` `!` `$` `,` `@` `'` `(` `)` `*` `%00` `%0a` `%09` `%23` (`#`) `%3f` (`?`) `%3b`.
Find the origin's delimiters first: `/account/settingsX` 404s but
`/account/settings;X` returns the page → `;` is an origin delimiter.

Normalization discrepancies — the cache matches a static rule (`/static/*`,
`/assets/*`, `*.css`) on the raw path while the origin resolves dot segments:
`/static/..%2Faccount/settings`, `/account/settings%2F%2E%2E%2Fstatic/x.css`,
`/assets/..%2f..%2faccount`. Static-directory rules are the most common
cache rules on CDNs (Cloudflare caches by extension by default).

Exact-match rules: `/robots.txt`, `/favicon.ico`, `/index.html` cached
unconditionally — `/robots.txt%2F..%2Faccount/settings` style paths.

### Poison DoS (cache denial)

`X-Forwarded-Host` to an unresolvable host poisons the cached page into a broken
state for every visitor until expiry. Real impact, trivial payload — but most
programs class it as DoS-adjacent; demonstrate once and describe.

## Phase 3 — proof standard

| Claim | Evidence |
|---|---|
| poisoning | **two requests**: the poisoned one, then a *victim* fetch showing attacker content |
| deception | authenticated request stored, unauthenticated fetch returns it |
| header injection | response containing the injected header value, fetched fresh |

A poisoned cache in your own session proves nothing — show the unauthenticated or
victim-perspective fetch. That is what makes this class hard to fake and easy to
validate.

## Cache identification

| Header | Tells you |
|---|---|
| `X-Cache: HIT/MISS` | generic |
| `Age:` > 0 | response was cached |
| `CF-Cache-Status` | Cloudflare |
| `X-Varnish`, `X-Served-By: cache-*` | Varnish / Fastly |
| `X-Drupal-Cache`, `wp-super-cache` | app-level |
| `Via: 1.1 varnish` | Varnish |

## Tooling

```bash
T=https://target/page
# unkeyed header discovery (Param Miner's list), reflection of the canary = candidate
ffuf -w /usr/share/seclists/Discovery/Web-Content/BurpSuite-ParamMiner/lowercase-headers \
     -u "$T?cb=FUZZ" -H "FUZZ: bazcanary123" -mr bazcanary123 -t 5
# unkeyed parameter discovery
ffuf -w /opt/wordlists/params/all.txt -u "$T?cb=hdr1&FUZZ=bazcanary123" -mr bazcanary123 -t 5
# two-request verification, always on a busted key
cb=baz$RANDOM
curl -s -H 'X-Forwarded-Host: baz-poison.example' "$T?cb=$cb" > /dev/null
curl -s -D - "$T?cb=$cb" | grep -iE 'x-cache|age:|baz-poison'   # marker on a clean fetch = cached
```

(The first ffuf uses `FUZZ` in both the header name and the buster, so each
header gets its own cache key.)

## Scope and safety

- Poisoning writes to the cache *every user shares*. Demonstrate once, then
  request purge or wait for TTL — do not keep re-poisoning.
- Prefer a poison payload that is obviously yours (`BAZ-<token>` in a comment)
  so operators can identify and purge.
- Cache deception reads *other users'* data. Save the smallest sample and treat
  it as sensitive data exposure, and rate it as such.
- Never poison with content that would harm users (malware, defacement). Proof
  is a benign marker.

## Anti-patterns

- Proving poisoning by re-fetching yourself — cache may be disabled for your IP
- Reporting "X-Forwarded-Host reflected" without showing it cached
- WCD without the unauthenticated confirmation fetch
- Leaving a poisoned entry live through report writing

## Real-world patterns

`search_disclosed_reports(query="cache poisoning <header>")`, `query="cache deception"`:

- Shopify #1695604 — cache-poisoning DoS on cdn.shopify.com ($3,800); #1096609 — Host-header cache poisoning DoS ($2,900).
- HackerOne #409370, #1181946 — DoS of static files through cache poisoning ($2,500).
- Expedia #1698316 — cache deception leading to account takeover; #1760213 — cache poisoning to stored XSS via a cookie parameter.
- Automattic #591302 — cached CORS header taking down the WP-JSON API.
- X/Twitter #84601 — XSS and cache poisoning via upload.twitter.com.

## Triage reality

- Many programs exclude cache-poisoning **DoS** or cap it at low/medium; poisoning that serves XSS, redirects or another user's data is high.
- Deception: the cached page must contain another user's sensitive data and be fetchable unauthenticated — show both.
- Always use a cache buster on your own tests and purge/expire what you poisoned.


## Tells from disclosed reports
- **Normalisation mismatches:** `\` treated as `/` by the CDN but 404 at the origin made every asset blockable (Shopify $3.8k). Path manipulation poisoned affiliate links.
- **Stored XSS via poisoning** on login pages (PayPal $18.9k, then a $20k bypass).
- **Deception:** authenticated pages cached under static-looking paths leaked PII and CSRF tokens (Shopify, Zendesk).
- **Host and X-Forwarded-Host** poisoning (New Relic, Inflection). Unkeyed headers are the classic entry.
- **Cacheable errors are the cheap poison.** Send an unkeyed junk header and see if the error is cached: `X-Forwarded-Host: junk` returning a cached 404 (MDN #1976449, $0, DoS-adjacent), an invalid header name like `h0st: x` cached as 502 (data.gov #942629), invalid methods (`ERROR`, `CRASH`) cached as 501 on Cloudflare (Exodus, $0), and Fastify's `Accept-Version` giving a cached 404 (#1025575). Most programs pay nothing for pure DoS; chain to something that serves attacker content.
- **Method override poisons static files.** `X-HTTP-Method-Override: HEAD` on a static file made the origin return an empty 200 that the cache stored (Mozilla AMO #2860983). Test on `/x.js/notexist` or a path where the query is not keyed.
- **Redirect and path tricks that cache a loop.** `//www.google.com/%2e%2e%2f` cached a self-referencing 301 (OWOX #291012); `X-Forwarded-Host: evil` cached a redirect (HackerOne #487, $100); a host with `/#` appended looped help.nextcloud (#429747). Repeat the poisoning request several times to get it stored (Shopify #1695604 needed many repeats).
- **Raw-keyed, resolved-at-origin paths overwrite other users' entries.** Linkpop #1848940 ($500): `/dp/VICTIM/../ATTACKER` is keyed raw by the cache but resolved by the origin, so one product's cache entry was replaced by another's. Look for user-supplied slugs in paths with dot segments.
