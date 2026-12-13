---
name: creative_hunting
description: Research method for bugs with no class name yet in the target's own code. Build an oracle, read anomalies as signals, attack parsers, normalisation, state machines, concurrency, types, caches, trust headers and second-order paths, then escalate an anomaly into a proven bug.
---

# Creative Hunting: zero-days in the application itself

> Checklists find the bugs checklists cover. Criticals that are not duplicates come from a custom component (an auth service, a sanitizer, a permission checker, a file pipeline, a pricing engine) behaving in a way its authors never considered.
>
> Every custom component is a small program with its own bugs. Your job is to find out how it decides, then make it decide wrong.

## The research loop

```
model -> assumption -> violate one thing -> diff against baseline -> anomaly?
   ^                                                                   |
   |                no: log what you learned, next assumption          |
   +---------------------------- yes: hypothesis -> narrow -> escalate <+
```

1. **Model the component.** What it receives, what it decides, what it trusts, what it calls next. Read the client (JS bundles, source maps, mobile app) to infer server logic: validation rules, field names, feature flags, hidden routes.
2. **List its assumptions.** "The id belongs to the caller", "the email is unique", "step 2 follows step 1", "the price comes from the catalog", "this header comes from our proxy", "the file is an image".
3. **Violate exactly one assumption**, minimally, and keep everything else identical to a working request.
4. **Diff against a baseline:** status, length, headers, body structure, timing, side effects (emails sent, objects created, balances changed). Use two accounts you own as the baseline pair.
5. **An anomaly is a lead.** Write it down (`lead:` note) before you chase it. Most criticals started as "that's odd".
6. **Narrow it** to the exact byte, field or step that matters. Then escalate: what does an attacker get from this behaviour, and what other component trusts the result?

## Build an oracle first

You can't see a bug you can't measure. Before fuzzing anything, capture what "normal" looks like.

```python
# /workspace/oracle.py - send variants of one request, flag anything that differs from baseline
import httpx, time, hashlib, json, sys
BASE = dict(method="POST", url="https://app.example.com/api/x", headers={"Authorization": "Bearer A"}, json={"id": 1})

def shot(req):
    t = time.perf_counter(); r = httpx.request(**req, timeout=30)
    return {"status": r.status_code, "len": len(r.content), "ms": int((time.perf_counter()-t)*1000),
            "ctype": r.headers.get("content-type"), "keys": sorted(r.json().keys()) if "json" in (r.headers.get("content-type") or "") else None,
            "hash": hashlib.md5(r.content).hexdigest()[:8], "set_cookie": "set-cookie" in r.headers}

base = [shot(BASE) for _ in range(3)]          # repeat: learn the natural jitter first
for name, variant in VARIANTS.items():           # dict of name -> modified request
    v = shot(variant)
    diff = {k: (base[0][k], v[k]) for k in v if v[k] != base[0][k] and k != "ms"}
    if diff or abs(v["ms"] - base[0]["ms"]) > 3 * max(50, max(b["ms"] for b in base) - min(b["ms"] for b in base)):
        print(name, diff, v["ms"])
```

Keep the oracle per feature. Re-run it whenever you learn something new.

## Anomalies and what they usually mean

| You observe | It often means | Next probe |
|---|---|---|
| 500 on `'` but 200 on `''` | String concatenated into a query or template | Boolean pair (`' AND '1'='1` vs `'1'='2`), time delay, error-based; also try `"`, `` ` ``, `)` |
| Different error text for a valid vs invalid object id | Existence oracle; authorization runs after the lookup | Enumerate real ids, then try reads and writes on them with your own session |
| 403 for an object id, 404 for a random id | Same as above: the object exists and the check is separate | Look for another endpoint touching the same object without the check |
| Response time grows with input length or regex characters | Backtracking regex or unindexed search | ReDoS is usually low; instead use the timing difference as a blind oracle for prefix matching (tokens, emails) |
| Response time differs for existing vs non-existing users | Enumeration through hashing or lookup cost | Only valuable with a secret space (reset codes, tokens) |
| Field present in the response that the UI never shows | Over-serialised model | Look for secrets (`token`, `secret`, `hash`, `internal_*`, `*_key`), other users' data, admin flags |
| Field the server echoes back after you add it | Mass-assignable model | Try `role`, `is_admin`, `org_id`, `owner_id`, `verified`, `plan`, `price`, `balance` |
| `Set-Cookie` or a new token on an endpoint that shouldn't log you in | Session minted by a side path (OTP, magic link, SSO callback) | Can that path be driven for another user? |
| `X-Cache: HIT`/`Age` on an authenticated response | Cache layer serving personalised content | Cache deception with path suffixes (`/settings/x.css`, `;.js`, `%2Fx.js`, `.json`) |
| Redirect `Location` built from your Host, X-Forwarded-Host or a parameter | Host trust | Reset-link poisoning, OAuth redirect, cache poisoning |
| `Access-Control-Allow-Origin` echoes your origin with credentials | CORS reflection | Read an authenticated JSON cross-site; check `null` origin and suffix tricks |
| Input reflected encoded differently in two places | Two renderers, two sanitizers | Find the context where decoding happens twice or not at all |
| `&lt;` turns into `<` after an edit-save cycle | Double decoding | Store an entity-encoded payload, then edit and save |
| JSON accepted as form, form accepted as JSON, or XML accepted | Parser switching by Content-Type | Send the same body in each format; XML means XXE; a framework with type coercion means type confusion |
| GraphQL "Did you mean …" | Introspection disabled, suggestions on | Recover the schema with clairvoyance, then test every mutation |
| Stack trace or version string | Exact component | Look up its known issues and default configurations (1-day), and its parser quirks |
| A parameter ignored by the UI but changing the response (`debug`, `preview`, `test`, `beta`, `admin`, `internal`, `_method`) | Hidden code path | Probe it with every value type; look for verbose output or skipped checks |
| `null`, `[]`, `{}` or `true` accepted where a string is expected | Weak typing | Type confusion: `{"email":["a@x","victim@y"]}`, `{"id":{"$ne":0}}`, `"amount":"1e9"` |
| The same action behaves differently when repeated quickly | Non-atomic check-then-act | Single-packet race (below) |
| An action allowed in the UI for role A, hidden for role B | UI-only authorization | Replay A's request with B's session |
| 401 on `/api/v2/x` but 200 on `/api/v1/x` or `/x` without the prefix | Old routes, gateway auth only on some paths | Older versions, other base paths, internal hostnames |
| 404 on `/admin` but 401/403 on `/admin/` or `/Admin` | Routing and auth mismatch | `/admin;/`, `/admin/.`, `//admin`, `/%61dmin`, `/admin..;/` |

## Technique families

### 1. Parser differentials
Two components parse the same input differently; the one that checks and the one that acts disagree.

- **JSON:** duplicate keys (`{"role":"user","role":"admin"}`; first-wins vs last-wins between gateway and service), unicode escapes in keys (`{"role":"admin"}`), comments and trailing commas (lenient parsers), huge numbers (`1e309`, `9007199254740993` losing precision in JS), `__proto__`/`constructor.prototype` keys (prototype pollution).
- **URLs:** `https://allowed.com@evil.com`, `https://evil.com#@allowed.com`, `https://allowed.com.evil.com`, `https://evil.com\@allowed.com`, `https:/\evil.com`, `//evil.com`, `/%2f%2fevil.com`, `https://allowed.com%2F@evil.com`, IDN/punycode lookalikes, trailing dot `allowed.com.`, mixed case and percent-encoded hosts. Validators and fetchers usually use different URL libraries.
- **Paths:** `/..;/`, `/.;/`, `/%2e%2e/`, `//`, `/%2f`, `;jsessionid=`, `%00`, trailing `/.`, case changes, `/api/v1/../v2/`. A proxy normalises, the app doesn't (or the reverse), and authorization runs at the wrong layer.
- **Parameters:** `a=1&a=2` (first vs last vs array), `a[]=1`, `a[x]=1`, the body versus the query, `_method=PUT` overrides, `X-HTTP-Method-Override`.
- **Content types:** the same payload as JSON, form, multipart and XML. Multipart quirks: a duplicate `name`, a `filename` with `../`, a missing boundary end, `Content-Type` inside parts, `filename*=UTF-8''…`.
- **Email addresses** (major ATO source). Identity checks, mail senders and SSO providers parse addresses differently:
  - encoded-word local parts `=?utf-8?q?attacker=40evil.com?=@victim.com`;
  - quoted local parts `"victim@victim.com"@evil.com`;
  - comments `victim@victim.com(@evil.com)`, source routes `@evil.com:victim@victim.com`;
  - unicode and punycode domains, a trailing dot `victim.com.`, `%0a`/`%00` and whitespace;
  - plus-tags and Gmail dots treated as unique or not.

  Test every email-binding flow (signup, invite, SSO/JIT provisioning, email change, domain verification for org join) with these. The goal is an address that the *check* sees as `@victim.com` while mail goes to you, or the reverse.

### 2. Identity and normalisation collisions
Two different strings become one identity somewhere: account merge, takeover, or bypass of uniqueness checks.

- Unicode normalisation (NFKC): `ﬀ`→`ff`, `ｅ`→`e`, `ᴬ`→`A`, `℡`→`TEL`.
- Case folding: `ß`↔`ss`, `ı`/`İ` (Turkish i), `ſ`→`s`, `K` (Kelvin sign) →`k`.
- Whitespace and invisible characters: leading or trailing spaces, `​`, ` `, a trailing `%00`.
- Email-specific: case in local parts, plus-tags, Gmail dots, IDN domains.

Register `victim` lookalikes with your own accounts and see whether login, password reset, SSO matching or mentions resolve to the other account. Reset flows that look a user up with a *different* normalisation than signup used are the classic critical.

### 3. State machines
Draw the flow as states and transitions (signup → verify → onboard; cart → checkout → pay → confirm; reset request → token → new password; invite → accept → role; MFA enrol → verify). Then:

- call step N+1 without step N, call a step twice, go back to an earlier step after a later one;
- carry a token or id from account A's flow into account B's flow;
- change the identity (email, phone, org) between steps;
- abandon a flow half-way and check what was already committed (accounts created, roles granted, emails verified);
- let the time window expire, then finish the flow.

Most "0-click ATO" and payment bypasses are a missing transition guard.

### 4. Concurrency
Check-then-act without a lock means limit overruns, double spends, duplicate redemptions and verify-while-changing identity races.

```python
# single-packet attack over HTTP/2: N requests released in one TCP packet
import asyncio, httpx
async def burst(n=20):
    async with httpx.AsyncClient(http2=True, headers={"Authorization": "Bearer A"}) as c:
        reqs = [c.build_request("POST", "https://app.example.com/api/redeem", json={"code": "GIFT"}) for _ in range(n)]
        rs = await asyncio.gather(*(c.send(r) for r in reqs))
        print([r.status_code for r in rs])
asyncio.run(burst())
```

The script above uses the installed `httpx` with `h2`. For tighter windows, `pip install h2spacex` gives a true single-packet attack over HTTP/2, with last-byte sync for HTTP/1.1. Turbo Intruder is a Burp extension and is not in this sandbox. Race different endpoints against each other too, not only the same one (confirm email and change email; apply coupon and checkout; accept invite and remove member). Widen the window by making the slow part slower (large payload, many items).

### 5. Type confusion and value edges
Send what the schema doesn't expect, one field at a time:

- **Types:** `[]`, `{}`, `null`, `true`, `0`, `"0"`, `"1e3"`, `[1,2]`, `{"$gt":""}`, an array where a scalar goes (`email[]=a&email[]=b`).
- **Numbers:** `-1`, `0`, `-0`, `0.0000001`, `1e-9`, `2147483648`, `9223372036854775808`, `NaN`, `Infinity`, very many decimals. Watch money rounding: pay 0.004 three times.
- **Strings:** empty, very long (truncation collisions at column limits: `admin` followed by spaces, then extra characters), unicode, `\r\n` (header and email injection), `%00`.
- **Ids:** other users', your own deleted ones, ids from another tenant, UUIDs of a different object type, `0`, `-1`, `*`, `%`.

### 6. Hidden surface from the client
The client usually ships more than the UI shows.

- Pull every JS chunk and source map (`*.js.map`). Grep routes (`/api/`, `fetch(`, `axios`, `graphql`), operation names, feature flags (`isEnabled(`, `flags.`, `beta`), roles (`isAdmin`, `can(`), hardcoded keys, internal hostnames and environment names.
- Call admin or beta endpoints with a normal session. Flip feature flags client-side (localStorage, query parameters, headers seen in code) to reach unreleased features. Unreleased features are the least reviewed code in the company.
- Mobile apps (APK) often hit older or broader APIs with weaker checks. Their endpoints are in the decompiled code.

### 7. Second-order and cross-context
Input stored now, used later by a different component with different assumptions:

- a profile name rendered in the admin panel (blind XSS), in a PDF (SSRF or file read via HTML), in a CSV export, in an email template (HTML or header injection), in logs viewed in a dashboard, or in an LLM prompt (prompt injection);
- a filename used in a later shell or git command, or in a storage path;
- a URL stored now and fetched later by a worker (SSRF from a cron or import job, with fewer protections than the request path).

Plant unique markers (`zz<marker>`, an OOB callback domain) in every field you control, then watch where they surface.

### 8. Trust in internal headers and hops
Services behind a gateway often trust headers the gateway is supposed to set:

- `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP` (IP allow-lists, rate limits);
- `X-Forwarded-Host`, `X-Host`, `Forwarded` (link generation, routing);
- `X-Original-URL`, `X-Rewrite-URL` (path-based auth bypass);
- `X-User-Id`, `X-User`, `X-Auth-User`, `X-Tenant-Id`, `X-Internal`, `X-Debug` (look in JS and error messages for header names).

Send them and see whether the response changes.

### 9. Cache layers
Find the cache key (which parts of the URL and which headers), then:

- **Deception:** an authenticated page plus a static-looking suffix (`/account/settings/x.css`, `/account;x.js`, `/account%2fx.png`, `/account/.css`). Fetch it logged-out and check whether it serves your data.
- **Poisoning:** unkeyed headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`) changing the response, fat GET bodies, parameter cloaking (`?a=1;b=2`), normalisation differences (`\` vs `/`, encoded characters). Use a cache-buster query on your own tests so you never poison real users.

### 10. Failure paths, time and locale
- **Fail-open:** what does the app do when a dependency fails? Force errors (huge input, invalid encoding, timeouts via slow external URLs) and see whether the check is skipped.
- **Expiry and time:** tokens checked against the wrong clock or column, time zones (a trial extended by changing the zone), DST, leap days, negative durations.
- **Locale:** different validation per language or region (`Accept-Language`, `?lang=`); currency conversion rounding between currencies.

## From anomaly to proven bug: the escalation ladder

1. **Reproducible?** Three times, from a clean state.
2. **Attacker-controlled?** Can someone without your privileges trigger it, or trigger it against someone else?
3. **What crosses a boundary?** Another user's data, another tenant, a higher role, the server's files or network, money.
4. **What trusts the result?** Follow the output into the next component (session, cache, email, admin view, payment provider, another service). That's usually where the critical is.
5. **Chain** with primitives already on file (`list_notes(tags=["primitive"])`).
6. **Prove it minimally** between your own accounts and file it. If it stops short of impact, keep it as a `primitive` note with exactly what's missing.

## Old bugs in new places
Most novel findings are known bug classes in places nobody looked:
- new features (check release notes, changelogs, "new" badges);
- new API versions and mobile endpoints;
- integrations and partner portals, acquired products on the company domain, regional and staging deployments;
- the edit, preview, import, export and admin views of an object, not just its main page.

## Assumptions worth breaking

| Developer assumption | Test |
|---|---|
| Only our frontend calls this | Call it directly with odd parameters, methods and content types |
| Users upload images | SVG with script or XXE, PostScript, polyglots, archives with symlinks |
| Ids are unguessable | Where else do they leak (emails, share links, other endpoints, websockets)? |
| This field is read-only | Include it in PUT/PATCH and in create |
| Nobody has two accounts | Register twice, compare everything, cross tokens between them |
| The rate limit protects this | Per IP, per account or per session? Header-based IP? Different endpoint for the same action? |
| This value comes from the server | Price, role, tenant, status, quantity: can the client set it? |
| Errors never contain data | Trigger every error path deliberately and read it |
| Step 2 always follows step 1 | Call step 2 first, twice, or for another account |
| The email is unique and verified | Normalisation, parser and race attacks on every email-binding flow |

## Tells from disclosed reports

Methods that paid in the "no class name" bucket of disclosed reports. Each is an assumption to violate.

- **Normalisation happens after the check.** Validate-then-normalise is the root of many bypasses: Unicode compat characters that fold into `/`, `.` or `a` after an allowlist (`evil.c℀.victim.test` in Node, `%2F` inside a host in curl), a trailing `%0a` or invisible U+180E on usernames and app names, and case variants of emails and UUIDs defeating uniqueness (Node #678487, curl #1565619, Phabricator #3921, Twitter #785243, Cloudflare #2094346). Probe each unique-name field with these.
- **A fix covers one failure mode.** After a patch, retry the same operation through a sibling input: other numeric edge (exponent overflow after div-by-zero), other encoding (case, `%00`, `\`), other client (mobile, TV, export). Cosmos #3018307 paid $15k for this.
- **Drop, repeat or array-ify one parameter.** Omitting an order id fell back to "latest order of anyone"; arrays of ids enumerated; an illegal id still flipped state to "voted"; `email` as an object reached a SQL driver (`{"email":{"email":1}}` bypassed login in a mysql sqlstring app) (Shopify #1044285, #1017576, Phabricator #434116, Stripe sample #1183335). Run every parameter through omitted, empty, array, object.
- **Rounding that disagrees with itself.** One code path ceils and another floors (seats `1.1`), or wraps negatives to unsigned (Krisp #1446090, Flickr #1755552). Test decimals, negatives and huge values wherever a quantity drives both access and price.
- **Trailing-dot and double-slash path variants.** `POST //api/...` skipped a gateway region rule and `host.` evaded deny-lists; both cost nothing to try on every 403 (Exness #1829170, Shopify #1086108).
- **Size as a weapon against response builders.** A header-reflecting parameter of 7000+ bytes made the server throw away its own response and emit a fresh one containing your header (Twitter #53843). Try oversized values wherever input lands in headers, cookies (`ref=` set as a 30-day cookie: a persistent cookie bomb, Shopify #105363), logs or emails.
- **Duplicate and contradictory framing.** Two `Content-Type` headers (image/png then text/html) from your own server through an image proxy turned an "images only" proxy into an HTML host (Shopify #1267677). A backend that returns `X-Accel-Redirect` reaches nginx `internal` locations (#1027873). When you control a backend that a proxy fronts, send it odd headers.
- **Filter evasion by alternate syntax.** CSS escapes `u\72l(http://…)` slipped past an image-proxy rewriter; `<svg><style><h1/><iframe src=…>` got an iframe through a PDF template filter; entity-encoded control chars `java&#13;script:` passed `allowed_uri?` (Chaturbate #745953, Shopify #1115139, Rails #3601655). When a sanitizer rewrites something, feed it the same thing in each alternate syntax.
- **Consumers that downgrade or ignore state.** A cookie parser dropping `Secure` after a TAB, accepting `Domain=co.uk.`, or aborting jar load on one bad cookie (curl #3972395, #3733905, #4021979). Mismatched parsers in mail, proxies and clients are worth a local fuzz run when the target's source is available.
- **Second-order markers in mail and export.** Fields you control flow into transactional email (first name, company name, display name), CSV exports (`=HYPERLINK`), PDFs and `mailto:` links (`body=` injection). Program payouts are low ($200-$1060) and many are N/A, so use these to prove a bigger chain: a spoofed legitimate-looking mail from the company's own domain is the stronger variant (8x8 #840688, GitLab #1935628, Shopify #72976).
- **Test the "other" product surface.** Mobile apps with exported activities and intents, desktop clients rendering server strings as HTML (call popup, user status), browser features (protocol handlers, `brave://` from `file://`, `download` attribute, `settingcontent-ms` without Mark of the Web) and CI bots that parse diffs (Homebrew #1167608) are less reviewed than the web app, and often pay as well (Nextcloud #1711847, Brave #390362, ok.ru #97295).
- **Server automation as an oracle for unseen objects.** Anything that acts for a user later (autoclose by commit message, flows by a removed staff member, notifications, link unfurlers, SSO token cache lasting an hour) is checked at configuration time, not at execution time. Create the automation, then change the permission under it and see whether it still fires (Phabricator #220909, Shopify Flow #3628961, Courier #880730).
