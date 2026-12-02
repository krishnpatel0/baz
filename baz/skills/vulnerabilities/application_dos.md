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
