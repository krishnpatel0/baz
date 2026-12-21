---
name: session_management
description: Session lifecycle flaws - fixation, missing invalidation on logout/password/MFA/role/email change, refresh token rotation and reuse, session puzzling, cookie scope and prefixes, cookie tossing, tokens in URLs/logs/Referer, remember-me and device tokens, IdP vs app session mismatch
---

# Session Management

A session is the server's memory that a browser (or app) already proved who it is. Bugs here are not about guessing credentials; they are about the **lifecycle** of that proof: who can plant it before login, how long it lives after the user tried to kill it, what else it is accepted for, and which other origins can write or read it. The class is crowded with noise ("session not expired on logout", "cookie has no HttpOnly"), so the work is to pick the variants that have a realistic attacker and prove that attacker end to end.

Real impact needs a **story with a named attacker**: someone who already holds a stolen cookie/token and the victim "fixes" it (change password, logout, enable MFA) but the attacker keeps access; someone who can write a cookie into the victim's browser (sibling subdomain XSS, CRLF, cookie tossing) and gets the victim to log in *as the attacker's session*; someone whose token leaks from a URL, log or Referer. Without such a story, report-it-and-move-on.

## Attack Surface

- Login, logout, "log out everywhere", session list/"active devices" page, password change/reset, email change, phone change, MFA enable/disable/recovery, role or permission change, account deactivation/deletion, team removal
- Cookie-session apps (`Set-Cookie`), JWT/opaque bearer sessions, refresh-token pairs, API keys minted from sessions, mobile apps sharing a backend with the web
- Anonymous pre-login sessions that become authenticated ones (carts, wizards, password-protected public shares, guest chat rooms)
- Multi-step flows that stash state in the session: password reset, MFA step, OAuth `state`, checkout, onboarding, invitation acceptance (session puzzling)
- SSO/OIDC/SAML: IdP session vs app session, back-channel/front-channel logout, `sid`/`session_state`
- "Remember me", trusted-device, "keep me signed in", biometric-unlock and long-lived device tokens
- Multi-host deployments: `app.`, `api.`, `admin.`, `*.shopify-apps`-style satellite apps sharing a parent domain; user-content subdomains; staging hosts under the same registrable domain

## Recon: read the session before attacking it

Log in once with a proxy running and capture everything. For each cookie/token note:

| Item | Where / how | Why it matters |
|---|---|---|
| Which cookie is the real session | delete cookies one at a time, replay a protected GET; the one whose removal logs you out | many apps set 5 cookies, only 1 matters; the others (CSRF, locale, `ARRAffinity`) are noise |
| Format | opaque random / signed (JWT, Rails/Flask/Django signed cookie, `itsdangerous`) / encrypted | signed-cookie sessions are **stateless**: logout cannot invalidate them unless a server-side denylist or version counter exists, so "not invalidated" is by design until proven otherwise |
| Attributes | `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`, `Max-Age`/`Expires`, `Partitioned`, prefix | scope = who can read/overwrite it (below) |
| Lifetime | `Expires` vs server-side idle/absolute timeout | set a cookie in a file and replay after a day/week |
| Rotation | does the value change at login, at privilege change, at MFA completion? | no rotation at login = fixation |
| Transport | cookie only, or also accepted via header, query (`?sid=`, `?token=`), body, path (`;jsessionid=`) | extra channels = leak and fixation channels |
| Companion state | CSRF token, `remember_*`, device cookie, refresh token, localStorage items | each has its own lifecycle; test them separately |

In Baz's browser: `browser_evaluate` with `() => document.cookie` shows non-HttpOnly cookies; `browser_network_requests` plus `part="response-headers"` shows `Set-Cookie` with full attributes; the proxy history shows which request first issues each cookie.

## Detection: probe -> signal

Use two browser identities (`browser_tabs(action="new", isolatedContext="attacker", ...)`) so a stolen-cookie replay is a *separate cookie jar*, not the victim's own tab.

| Probe | Vulnerable signal |
|---|---|
| **Fixation.** Note the session cookie as anonymous (before login). Log in. Compare | cookie value unchanged after login, and the old value now authenticated |
| **Fixation, active.** Plant a value in an isolated jar (`document.cookie="sid=KNOWN; path=/"` or `Cookie` header), log in with that jar as the victim | logged in under `KNOWN`, so the attacker who set `KNOWN` is logged in too. Server accepts client-chosen IDs (no server-generated check) |
| **Fixation via MFA step / sub-flow.** Session id before and after the 2FA step, before/after password-protected share unlock, before/after guest chat join | id not rotated at that privilege boundary (Nextcloud public share and Talk room) |
| **Logout.** Copy session cookie/token. Click logout. Replay a protected GET with the copied value from the other jar | 200 with data = not invalidated server-side (only the browser copy was deleted). Check the **API** and a **mobile token** too, not just the page |
| **Logout, back button / cache.** Logout, then browser back | protected page rendered from cache (`Cache-Control: no-store` missing). Weak; report only with sensitive data and no re-fetch |
| **Password change, session B.** Log in twice (jars A, B). Change password in A. Use B | B still works = other sessions survive password change. Test B's **refresh token** too, and whether B can change the password again without the old one (HackerOne GraphQL #283847) |
| **Password reset.** Same, but via the reset email flow | old sessions and refresh tokens survive a reset (Gener8 #917213, Airflow CVE-2023-40273) |
| **MFA enable.** Two jars, enable TOTP in A, reload B | B not forced to step-up; B can change password or disable MFA without a code (Grammarly #667739, SideFX #2234736 $300) |
| **Email/phone change, role change, user disabled/deleted/removed from org** | session/token keeps old privileges; deleted user's token still works; removed team member still reads data |
| **Concurrent sessions.** Log in 20 times, list the sessions page | no cap and no device list, or the list lacks a per-session revoke; revoking in the list does not actually kill the token |
| **Refresh rotation.** Use refresh token R1 -> get R2. Replay R1 | R1 works again = no rotation. If R1 gives a *new* chain, no reuse detection. Correct behaviour: R1 replay revokes the whole family (including R2) |
| **Refresh token binding.** Use a refresh token from a different IP/UA/device/client_id | accepted. Also: refresh token usable with a different `client_id`, or issued for a public client without PKCE-less constraint |
| **Access token after revoke.** Revoke the session, call the API with the access token before its `exp` | still valid until expiry; note the lifetime (15 min is fine, 30 days is not) |
| **Absolute timeout.** Keep using a session with periodic requests for the claimed max lifetime | sliding expiry with no absolute cap; cookie `Expires` years ahead (Twitter "remember me" #37822: auth_token valid ~10 years, no bounty) |
| **Cookie replay across hosts.** Send the prod session cookie to staging/api/admin hosts under the same domain, and vice versa | accepted = shared signing key; staging account takeover pivots to prod |
| **Token in URL.** Search proxy history for the session value outside `Cookie`/`Authorization` | in query/path (`?sid=`, `;jsessionid=`, magic-link, SSE/WebSocket URLs, export links); then check `Referer`, access logs, analytics, third-party scripts |
| **Predictability.** Collect 20+ ids (curl loop against the login page) | sequential, timestamp, short, `md5(user+time)`, base64 of `user:ts`. See `insecure_randomness` |
| **Session puzzling.** Start flow X (reset for victim, MFA step, SSO callback) in jar A, then call a post-login-only endpoint | the shared session variable (`user_id`, `email`, `mfa_ok`, `reset_user`) set by flow X satisfies a different flow's check |

Use `browser_evaluate` with `() => fetch('/api/me',{credentials:'include'}).then(r=>r.status)` as a cheap "am I authenticated" oracle from any tab/jar.

## Exploitation and Escalation

### Fixation

Three ways to get a known session ID into the victim:

1. **Cookie write primitive on a related origin** (the only one that works against a modern `HttpOnly` + server-generated-ID app when login does not rotate): XSS or HTML injection on any sibling subdomain, CRLF/header injection (`%0d%0aSet-Cookie:sid=X;domain=.target.com`; seen in DoD, ownCloud, MariaDB reports), a user-content host, a takeover (`subdomain_takeover`), or an open HTTP port on the same host (cookies are not isolated by port). Cookie in browser: `document.cookie="_session=ATTACKER;domain=.target.com;path=/;Secure"`.
2. **Session ID in the URL/header accepted** (`?JSESSIONID=`, `;jsessionid=`, `X-Session-Id`, magic-link ids): send the victim a link.
3. **MITM on HTTP** or a Set-Cookie-accepting HTTP sibling (a non-`Secure` cookie can overwrite a `Secure` one in some clients: curl cookie injection #1560324).

PoC shape: attacker logs in as themselves (account B), copies `_session`; plants it in the victim's browser; victim logs in (or is silently logged in via SSO redirect); attacker's browser, still holding the same value, now reads victim data. In Baz do this with two isolated tabs: tab "victim" gets `document.cookie` set from tab "attacker"'s value, victim logs in, attacker tab reloads `/api/me`.

**Pre-auth shared state fixation (often missed):** password-protected public shares and guest rooms (Nextcloud #237184, #1181962). The anonymous session is pre-provisioned; entering the password marks that same session unlocked. Attacker pre-sets the cookie in the victim's browser (or just waits and steals it), victim enters the password, attacker's copy is now authorised.

**Satellite-app fixation** (Shopify Flow/Transporter/Launchpad #423136): server-side-id apps on `*.vendor-apps.com` where an accepted XSS elsewhere on the parent domain writes `_flow_session=ATTACKER;domain=.parent` and the victim's SSO login binds to it. Check every app under a shared parent domain whose session is an opaque ID rather than a signed cookie.

### Invalidation failures (the commonest finding, lowest payout)

Chain it or it is "informative": **stolen cookie + victim changes password** is the realistic story. Strengthen with: attacker session can *also* change the password/email again (re-take after recovery), disable MFA, mint API tokens or add an SSH key that survives. Refresh tokens that survive password reset are the strongest variant (Gener8 #917213), since the attacker never loses access, not even at access-token expiry. "Pending MFA logins not expired on password change" (Moneybird #743518) is the pre-MFA analogue: half-authenticated sessions outlive the credential reset.

### Refresh and device tokens

- **No rotation / no reuse detection:** capture R1 from a mobile app's proxy log, victim keeps using R1->R2->R3, attacker uses R1 later. Either R1 still works (no rotation) or both chains stay alive (no family revocation).
- **Replay race:** send the same refresh request 20x in a single-packet burst; if two return distinct valid chains the rotation is not atomic (`race_conditions`).
- **Refresh tokens not tied to client or scope:** swap `client_id`/`scope` and ask for a more powerful access token; refresh token from a low-trust app accepted by the admin API.
- **Device/trusted-browser tokens** ("skip MFA for 30 days"): see whether the token is bound to the user (try it on another user), whether it survives password change and "log out everywhere", and whether it is a bare user id/predictable value. See `mfa_bypass`.
- **Remember-me cookies:** decode them. `base64(user:expiry:md5(...))`, bare user ids, unsigned serialisations, tokens that never rotate, tokens still accepted after logout. Spring `remember-me` and legacy PHP `user_auth_token` patterns recur (Shopify #105991: a remember-me style token was created even when the box was unchecked, and regenerated an admin session cookie via `/admin/users.json`).

### Session puzzling (aka session variable overloading)

Frameworks keep one server-side bag per session. Find two flows writing the same key. Examples: password-reset step 1 writes `session.user_id = victim` before the token is validated and the profile page trusts `user_id`; OAuth/SSO callback writes `email` that the "complete your profile" page reuses; a guest checkout writes `customer_id`; an MFA step stores `pending_user` and the next step reads `user` if `pending_user` is empty. Recipe: map the session keys each endpoint reads/writes (white-box reading is quick; black-box: run flow X for victim, stop midway, then request pages from other flows and watch for identity changes). A reset for `victim@x` started in jar A, then `GET /account` in jar A, is the classic probe.

### Cookie scope, tossing and prefixes

Cookies are scoped by **site (registrable domain), not origin**: any subdomain can set `Domain=.target.com` cookies that shadow or overwrite the parent's; ports and schemes are ignored for writes.

- **Tossing:** attacker-controlled sibling writes `session=ATTACKER; Domain=.target.com; Path=/app`. With a longer/more specific `Path`, the browser sends it **first**, ahead of the real cookie, and many servers read the first value. AWS found unauthenticated `go-httpbin` on `*.aws.dev` whose `/cookies/set` honoured an arbitrary `Domain=aws.dev` (#3966599).
- **Impacts of tossing:** session fixation, CSRF-token overwrite for double-submit CSRF (see `csrf`), forcing locale/theme/redirect cookies into XSS or open redirect, logging the victim out repeatedly (cookie jar overflow: write 180+ cookies to evict the real one; sub-domain-to-DoS), breaking `__Secure-`-less apps.
- **Prefixes:** `__Host-` (must be `Secure`, `Path=/`, no `Domain`) cannot be set from a sibling; `__Secure-` only demands `Secure` so it **can** still be tossed from a sibling over HTTPS. Missing prefix on a session cookie that could carry one is hardening only. Where `__Host-` is used, test **parser differentials**: percent-encoded or exotic names reaching the server as the prefixed name (Rack and Ruby `CGI::Cookie` URL-decoded cookie names, so `__%48ost-session` spoofed the prefix: #895727, #1464396 $2,000); duplicate names; a leading space or `$Version`-style legacy parsing; unicode normalisation in WAF/proxy layers.
- **Domain attribute checks:** `Set-Cookie` with `Domain=.co.uk`/public suffix, trailing-dot hostnames (`target.com.`) and IP/`localhost` quirks accepted by clients (curl CVE-2022-27779 trailing-dot TLD cookie, #1565615; libpsl disabled #3475472). These are library bugs; only relevant when the product is the library.
- **Over-broad `Domain`:** the app sets `Domain=.target.com` for the session so **every** subdomain (including user-content, marketing, vendor-hosted `help.target.com`, dangling CNAMEs) receives it. This is the real vulnerability: cookie theft by XSS/takeover on any one host. Enumerate which hosts receive the cookie by browsing each with the proxy.
- **`SameSite`:** `None` without need, or missing and relying on Chrome's Lax default (see `csrf` for the 2-minute Lax+POST window).

### Tokens leaking in transit and at rest

- Session/magic-link/export tokens in the URL leak via `Referer` (third-party scripts, images, outbound links on that page), browser history, proxy/CDN/access logs, SSE/WebSocket connect URLs, analytics (Google Analytics with `authenticity_token` in the post-login URL). Test: load the page containing the token URL and read the `Referer` your own listener or `interactsh-client` receives from an embedded `<img src=//oast>` you can inject, or check `Referrer-Policy`. Apps that set `strict-origin-when-cross-origin` still leak when the 3rd-party is same-site or the policy is overridden per element.
- Tokens in `localStorage`: any XSS (including third-party script) reads them; no HttpOnly protection. Chain it with `xss`, do not report it alone.
- Verbose error pages, debug endpoints (`/debug`, actuator `httptrace`, Django debug, Rails `better_errors`) and `/api/sessions` admin lists dumping other users' session ids or tokens (see `information_disclosure`).
- Local storage on clients: desktop and CLI tools writing bearer/refresh tokens world-readable (AWS VDP #3630605: Kiro IDE auth file `0644`), mobile apps writing tokens to backups or logs.

### SSO, IdP and app session mismatches

- Logging out of the **IdP** does not end the **app** session (no back-channel logout) or vice versa: a revoked employee keeps app access until the app idle timeout. Test: sign in via SSO, kill the IdP session / disable the IdP user, keep using the app.
- OIDC `sid`/SAML `SessionIndex` not checked on logout; `id_token_hint` logout endpoint is CSRF-able and unauthenticated (see `csrf`, `protocols/oauth`).
- App session outlives the **IdP-side email/role change**: user removed from the group in the IdP, app still shows admin because roles were copied at first login.
- Two ways to log in (password and SSO) share an account but not a session policy: enabling SSO enforcement does not kill password sessions; enabling MFA via the app does not stop SSO logins. Test both paths end to end.
- Login CSRF/ROPC-style grants (`/oauth/token` password grant) can mint sessions that skip login hooks such as email verification (GitLab #2676025, closed as none; still a reminder to test every token-minting endpoint).
- Pre-login cookies that carry across a **sign-in-as-other-user**: impersonation/"login as" features that do not stamp the session with the impersonator and that persist after "stop impersonating".

### Mobile vs web

- Mobile apps use long-lived refresh/device tokens from the same backend; web logout and password change usually only clear web cookies. Test both directions with a proxied app or by replaying the app's token endpoint with curl.
- Biometric/PIN unlock stores the token in Keychain/Keystore; check `allowBackup`, logs and shared preferences (see `technologies` and `android` skills).
- Deep links (`app://login?token=`) and universal links carry session or magic-link tokens through the OS: another app can register the scheme.
- WebViews inherit cookies; embedded browsers may lack `SameSite` enforcement.

## Bypasses

- **"Invalidated" only for the cookie, not the token:** the browser session dies but the bearer in `Authorization`, the API key, the websocket ticket, the export URL or the refresh token lives on. Test every credential class issued during login.
- **Denylist by session id, not by user:** password change adds only the *current* id to a revocation list. Check B, C, D sessions and API/mobile ids.
- **Revocation checked at login, not per request** (cache TTL, JWT `iat` vs `password_changed_at` never compared, edge cache validating signature only). Wait out cache TTL and retest; see `authentication_jwt`.
- **ID rotates on login but old pre-auth value still honoured** for a grace period (race window), or rotation happens on `/login` but not on the OAuth/SSO/magic-link/MFA-complete path. Test **each** authentication entry point separately.
- **Sticky sessions / load balancer cookies** (`ARRAffinity`, `AWSALB`) are not session ids; do not report them as fixation.
- **Client-side expiry:** cookie `Expires` deleted by the browser but the server never expires the id. Replay with `curl -b` days later.
- **Fixation filter bypasses:** servers that reject an unknown id but accept any *well-formed* one (generate-on-first-use); ids accepted in lowercase/uppercase variants or with trailing junk; the server regenerates on login but only if a cookie exists, so send none first and plant the value via a second, unauthenticated, endpoint that "adopts" an id (SSO callback, `?sid=`).
- **Old and legacy auth routes:** `/login.php`, `/api/v1/login`, `/mobile/auth`, SAML ACS and magic-link verify skip the new rotation logic added to the main form.

## Tooling in Baz's sandbox

```bash
# Two jars, replay stolen cookie after logout
curl -s -c victim.jar -d 'email=v@x&password=...' https://TARGET/login -o /dev/null
SID=$(awk '$6=="session"{print $7}' victim.jar)
curl -s -b victim.jar https://TARGET/logout -o /dev/null
curl -s -H "Cookie: session=$SID" https://TARGET/api/me -w '\n%{http_code}\n'   # 200 + data = not invalidated

# Refresh token reuse
curl -s -X POST https://TARGET/oauth/token -d "grant_type=refresh_token&refresh_token=$R1&client_id=..."   # first use -> R2
curl -s -X POST https://TARGET/oauth/token -d "grant_type=refresh_token&refresh_token=$R1&client_id=..."   # replay: should fail and revoke R2

# Predictability: sample IDs and look at them
for i in $(seq 1 30); do curl -sI https://TARGET/ | grep -i '^set-cookie: *sid' ; done | sort | head
```

```python
# Entropy / pattern check on collected IDs (python3)
import base64, collections, math
ids = open('ids.txt').read().split()
print(len(ids), set(len(i) for i in ids))
for i in ids[:5]:
    try: print(i, base64.urlsafe_b64decode(i + '=' * (-len(i) % 4)))
    except Exception: pass
H = lambda s: -sum(c/len(s)*math.log2(c/len(s)) for c in collections.Counter(s).values())
print([round(H(i), 2) for i in ids[:5]])
```

Browser (isolated jars): `browser_tabs(action="new", isolatedContext="attacker", url=...)` for the attacker jar and a default tab for the victim; `browser_evaluate` with `() => document.cookie = "sid=KNOWN; path=/"` plants a cookie in the **same-origin** jar. To prove sibling-subdomain tossing, first navigate that tab to the sibling host (a real subdomain you control or an XSS on it) and set `Domain=.target.com`. Cookies with `HttpOnly` cannot be read via JS: read them from the proxy history or the network panel instead. JWT sessions: `jwt_tool`/python decoders and the `authentication_jwt` skill. Use `interactsh-client` to detect Referer leakage and for collecting URL-borne tokens from images.

The PoC page for cookie-write attacks can be served locally (`python3 -m http.server 8088 -d /workspace/pocs`) from a **different registrable domain than the target**, which models a true attacker page; a sibling-subdomain primitive must come from an actual bug on a subdomain, not from your own host.

## Proof standard

- **Invalidation:** two jars, timestamps and request/response pairs: login A and B, change password (or logout/enable MFA) in A, call an authenticated endpoint in B that returns the victim's data or changes state. Include the **old token still working N minutes later**. For refresh-token claims show R1 reuse after rotation or after password reset.
- **Fixation:** the pre-login value, the post-login value (identical), and the second jar making an authenticated call with it. Say how the value reaches the victim (which primitive: subdomain XSS, CRLF, URL param) and show that primitive working, otherwise the report is theoretical.
- **Tossing:** `document.cookie` write from sibling, browser sends both cookies, server uses the attacker's. Show the request with both `Cookie` entries and ordering.
- **Leakage:** the actual leaked value in a Referer/log line and proof it is still a valid session (replayed in a clean jar).
- State the attacker prerequisite and the clock (idle/absolute lifetime), as triage decides on both.

## Triage reality

- Rejected or informative on most programs: "session not invalidated after logout" with no theft path (WakaTime #244875, #245124, #798812, WordPress #18503, Gratipay #193556, Shopify #3161827 "intended behaviour"), cookie flag nits (no `HttpOnly`/`Secure` on a non-session cookie), `Expires` far in the future alone (Twitter #37822), "session not expired after idle" with no number, back-button caching of non-sensitive pages. Programs often cite "if the attacker has your cookie they already have your account".
- Paid, low to medium ($100-$540): other sessions survive password change/reset/MFA enable (SideFX $300, Airflow CVE $540, Hiro $150 for logout bypass), especially with refresh tokens or API-token minting from the stale session; fixation on a public share or guest room with a concrete write primitive (Nextcloud $100).
- Higher: cookie tossing or fixation with a **working primitive** that ends in account takeover, over-broad `Domain` plus an XSS/takeover on a sibling, predictable/enumerable session IDs (DoD #1150573: session id in a portal URL let one user view any service member's data), a token-minting endpoint that skips authentication (Snapchat #921780: logout endpoint took a `user_id` and issued a session for it, critical), IdP-offboarding gaps in enterprise apps.
- Dups are heavy; check for a documented "session policy" or "log out everywhere" feature (if it exists and works, a missing global logout is not a bug).

## Tells from disclosed reports

- **Sessions kept alive through credential changes:** old sessions survive password change (Omise #514577, UPchieve #1295187, DoD #1069392, RelateIQ #10186, Uzbey #17252), reset (Gener8 #917213 refresh tokens, Airflow CVE-2023-40273 $540), MFA enable (Grammarly #667739, SideFX #2234736 $300), and pending-MFA logins survive password change (Moneybird #743518). HackerOne's own GraphQL session could still change the password after a password change (#283847).
- **Logout does not kill the server session:** WakaTime (#244875, #245124, #798812), WordPress.com (#18503), Shopify themes (#3161827, closed as intended). A back-button variant (Hiro #3062299, $150). Chat widgets (Intercom) retained identity after logout (Legal Robot #249798).
- **Same ID before and after login:** JSESSIONID and XSRF token unchanged (RelateIQ #2421), cookie importable into a clean browser (Acronis #1486341, ReddAPI #6504).
- **Pre-auth shared sessions:** password-protected Nextcloud public download (#237184) and Talk room (#1181962, $100): the cookie was provisioned before the password and never replaced.
- **Fixation via a cookie primitive on a related host:** XSS on `*.shopifycloud.com` writing `_flow_session` with `domain=.shopifycloud.com`, then victim SSO login (Shopify #423136); CRLF injection setting `Set-Cookie ... domain=.target` on DoD, ownCloud docs (#154275), MariaDB downloads (#490997), Khan Academy (#13314). Treat any CRLF/header injection as a cookie-write primitive.
- **Cookie-jar/parsing library bugs that spoof prefixes or scopes:** Rack decoded cookie names so `__%48ost-` forged `__Host-` (Rails #895727); Ruby `CGI::Cookie.parse` same (#1464396, $2,000); curl cookie injection from HTTP (#1560324), trailing-dot TLD (#1565615), `.co.uk` without libpsl (#3475472).
- **Cookie tossing in the wild:** unauthenticated go-httpbin on `*.aws.dev` honoured `Domain=aws.dev` on `/cookies/set` (AWS VDP #3966599). Hunt for httpbin, request-echo, `/set-cookie`, language/theme-setting and redirect endpoints on sibling hosts that accept a `domain` parameter.
- **Remember-me and long-lived tokens:** Twitter `auth_token` with a ~10-year expiry (#37822); Shopify created a remember token with the box unchecked and the token re-minted an admin session cookie (#105991, $500).
- **Token-minting endpoints that skip authentication:** Snapchat `/scauth/otp/droid/logout` accepted a victim `user_id` and returned a login for it (#921780); WakaTime accepted a replayed captured login response during a failed login (#3120790, high but no bounty), a client-trusted-response pattern worth testing wherever the client decides whether login succeeded.
- **Predictable or enumerable sessions:** a DoD portal showed any service member's PII by typing another member's session id (#1150573); cookie in URL on ownCloud apps (#83667); token in URL (Sifchain #1197078, none).
- **Sessions on the endpoint side:** CLI/IDE tools writing OAuth/refresh tokens `0644` (AWS Kiro #3630605); WebAuthn credentials surviving user deletion so a recycled user id inherits an old key (Nextcloud #1202590); see `webauthn_passkeys`.
- **Old unauthenticated login-ish endpoints:** `otp/login`, `/oauth/token` ROPC and SSO ACS often skip hooks (email verification, device check, rotation). Test every endpoint that returns a session.
- **What programs closed:** no-bounty logout and expiry reports almost always cite "requires prior compromise"; the same bug with an attacker story (subdomain write primitive, refresh token outliving password reset, public-share fixation, URL-borne token leaking Referer to a third party) was accepted.
