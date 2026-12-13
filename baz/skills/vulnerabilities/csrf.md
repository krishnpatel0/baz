---
name: csrf
description: CSRF testing covering token bypass, SameSite cookies, CORS misconfigurations, and state-changing request abuse
---

# CSRF

Cross-site request forgery abuses ambient authority (cookies, HTTP auth) across origins. Do not rely on CORS alone; enforce non-replayable tokens and strict origin checks for every state change.

## Attack Surface

**Session Types**
- Web apps with cookie-based sessions and HTTP auth
- JSON/REST, GraphQL (GET/persisted queries), file upload endpoints

**Authentication Flows**
- Login/logout, password/email change, MFA toggles

**OAuth/OIDC**
- Authorize, token, logout, disconnect/connect endpoints

## High-Value Targets

- Credentials and profile changes (email/password/phone)
- Payment and money movement, subscription/plan changes
- API key/secret generation, PAT rotation, SSH keys
- 2FA/TOTP enable/disable; backup codes; device trust
- OAuth connect/disconnect; logout; account deletion
- Admin/staff actions and impersonation flows
- File uploads/deletes; access control changes

## Reconnaissance

### Session and Cookies

- Inspect cookies: HttpOnly, Secure, SameSite (Strict/Lax/None)
- Lax allows cookies on top-level cross-site GET; None requires Secure
- Determine if Authorization headers or bearer tokens are used (generally not CSRF-prone) versus cookies (CSRF-prone)

### Token and Header Checks

- Locate anti-CSRF tokens (hidden inputs, meta tags, custom headers)
- Test removal, reuse across requests, reuse across sessions, binding to method/path
- Verify server checks Origin and/or Referer on state changes
- Test null/missing and cross-origin values

### Method and Content-Types

- Confirm whether GET, HEAD, or OPTIONS perform state changes
- Try simple content-types to avoid preflight: `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`
- Probe parsers that auto-coerce `text/plain` or form-encoded bodies into JSON

### CORS Profile

- Identify `Access-Control-Allow-Origin` and `-Credentials`
- Overly permissive CORS is not a CSRF fix and can turn CSRF into data exfiltration
- Test per-endpoint CORS differences; preflight vs simple request behavior can diverge

## Key Vulnerabilities

### Navigation CSRF

- Auto-submitting form to target origin; works when cookies are sent and no token/origin checks are enforced
- Top-level GET navigation can trigger state if server misuses GET or links actions to GET callbacks

### Simple Content-Type CSRF

- `application/x-www-form-urlencoded` and `multipart/form-data` POSTs do not require preflight
- `text/plain` form bodies can slip through validators and be parsed server-side

### JSON CSRF

- If server parses JSON from `text/plain` or form-encoded bodies, craft parameters to reconstruct JSON
- Some frameworks accept JSON keys via form fields (e.g., `data[foo]=bar`) or treat duplicate keys leniently

### Login/Logout CSRF

- Force logout to clear CSRF tokens, then chain login CSRF to bind victim to attacker's account
- Login CSRF: submit attacker credentials to victim's browser; later actions occur under attacker's account

### OAuth/OIDC Flows

- For connect/link flows, load `protocols/oauth`. After a forged link, exercise every downstream identity consumer before scoring impact
- Abuse authorize/logout endpoints reachable via GET or form POST without origin checks
- Exploit relaxed SameSite on top-level navigations
- Open redirects or loose redirect_uri validation can chain with CSRF to force unintended authorizations

### File and Action Endpoints

- File upload/delete often lack token checks; forge multipart requests to modify storage
- Admin actions exposed as simple POST links are frequently CSRFable

### GraphQL CSRF

- If queries/mutations are allowed via GET or persisted queries, exploit top-level navigation with encoded payloads
- Batched operations may hide mutations within a nominally safe request

### WebSocket CSRF

- Browsers send cookies on WebSocket handshake
- Enforce Origin checks server-side; without them, cross-site pages can open authenticated sockets and issue actions

## Bypass Techniques

### SameSite Nuance

- Lax-by-default cookies are sent on top-level cross-site GET but not POST
- Exploit GET state changes and GET-based confirmation steps
- **Lax+POST window (Chrome):** a cookie set *without* a `SameSite` attribute is still sent on top-level cross-site POST for 2 minutes after it was set. If any GET re-issues the session cookie (SSO round trip, `/login?next=`, token refresh), open it in a popup first, then auto-submit the POST form
- **SameSite is per site, not per origin:** `a.target.com` and `b.target.com` are same-site. XSS, an HTML injection or a subdomain takeover on *any* sibling subdomain (`subdomain_takeover`) sends `SameSite=Strict` cookies too — the token is then the only defence
- Firefox and Safari have not enabled Lax-by-default: a cookie with no `SameSite` attribute is sent on cross-site POST there. Note which browsers the PoC works in
- Legacy or nonstandard clients may ignore SameSite; validate across browsers/devices

### Origin/Referer Obfuscation

- Sandbox/iframes can produce null Origin; some frameworks incorrectly accept null
- `about:blank`/`data:` URLs alter Referer
- Ensure server requires explicit Origin/Referer match

### Method Override

- Backends honoring `_method` or `X-HTTP-Method-Override` may allow destructive actions through a simple POST

### Token Weaknesses

- Accepting missing/empty tokens
- Tokens not tied to session, user, or path
- Tokens reused indefinitely; tokens in GET
- Double-submit cookie without Secure/HttpOnly, or with predictable token sources

### Content-Type Switching

- Switch between form, multipart, and `text/plain` to reach different code paths
- Use duplicate keys and array shapes to confuse parsers

### Header Manipulation

- Strip Referer via meta refresh or navigate from `about:blank`
- Test null Origin acceptance
- Leverage misconfigured CORS to add custom headers that servers mistakenly treat as CSRF tokens

## Special Contexts

### Mobile/SPA

- Deep links and embedded WebViews may auto-send cookies; trigger actions via crafted intents/links
- SPAs that rely solely on bearer tokens are less CSRF-prone, but hybrid apps mixing cookies and APIs can still be vulnerable

### Integrations

- Webhooks and back-office tools sometimes expose state-changing GETs intended for staff
- Confirm CSRF defenses there too

## Chaining Attacks

- CSRF + IDOR: force actions on other users' resources once references are known
- CSRF + Clickjacking: guide user interactions to bypass UI confirmations
- CSRF + OAuth mix-up: bind victim sessions to unintended clients
- Trace each forged value into later consumers (recovery, invitations, payments, authorization, exports). Try undisclosed action routes with GET/POST and form/JSON. A GET 404 does not rule out the action. Prove the highest reachable impact. A successful write is not the chain boundary

## Testing Methodology

1. **Inventory endpoints** - All state-changing endpoints including admin/staff
2. **Note request details** - Method, content-type, whether reachable via simple requests
3. **Assess session model** - Cookies with SameSite attrs, custom headers, tokens
4. **Check defenses** - Anti-CSRF tokens and Origin/Referer enforcement
5. **Attempt preflightless delivery** - Form POST, text/plain, multipart/form-data
6. **Test navigation** - Top-level GET navigation
7. **Trace downstream use** - Exercise every security-relevant consumer of forged state across plausible methods
8. **Cross-browser validation** - Behavior differs by SameSite and navigation context

## False Positives

- Token verification present and required; Origin/Referer enforced consistently
- No cookies sent on cross-site requests (SameSite=Strict, no HTTP auth) and no state change via simple requests
- Only idempotent, non-sensitive operations affected

## Pro Tips

1. Prefer preflightless vectors (form-encoded, multipart, text/plain) and top-level GET if available
2. Test login/logout, OAuth connect/disconnect, and account linking first
3. Validate Origin/Referer behavior explicitly; do not assume frameworks enforce them
4. Toggle SameSite and observe differences across navigation vs XHR
5. For GraphQL, attempt GET queries or persisted queries that carry mutations
6. Always try method overrides and parser differentials
7. Combine with clickjacking when visual confirmations block CSRF

## Probe → signal

First check whether the session cookie is even sent cross-site:
`Set-Cookie: ...; SameSite=Lax` (default in Chromium when unset) blocks
cross-site POST, `SameSite=None; Secure` allows it. Lax still allows top-level
**GET** navigations.

| Probe | Vulnerable signal |
|---|---|
| Replay the state-changing request with the CSRF token removed | 2xx and state changed |
| Token from **your** session in the victim's request | accepted — token not bound to session |
| Empty token, `token=` / `token[]=` / wrong length | accepted — presence-only check |
| Switch method: POST → GET (`?param=value`) or `_method=POST` | action performed via GET (works under SameSite=Lax as a top-level navigation) |
| Content type `application/json` → `text/plain` body `{"a":1}` or form-encoded | JSON endpoint accepts a "simple" content type → no preflight → forgeable |
| Remove/alter `Origin` and `Referer` (`<meta name="referrer" content="no-referrer">`) | check skipped when header absent |
| Referer contains allowed host as substring (`https://attacker.tld/?target.com`) | weak referer validation |
| Login CSRF: force login into attacker's account | victim's later actions (saved cards, uploads) land in attacker's account; chains with self-XSS |
| OAuth connect / account-linking without `state` | victim account linked to attacker identity → ATO (`account_takeover`) |
| GraphQL over GET or form content type | mutations forgeable |
| WebSocket handshake without Origin check | CSWSH (`protocols/websocket`) |

## PoC templates

```html
<!-- form POST, auto-submit -->
<form action="https://target.com/api/email" method="POST">
  <input name="email" value="attacker@evil.tld">
</form><script>document.forms[0].submit()</script>

<!-- JSON body via text/plain (needs a server that parses it as JSON) -->
<form action="https://target.com/api/settings" method="POST" enctype="text/plain">
  <input name='{"role":"admin","x":"' value='"}'>
</form><script>document.forms[0].submit()</script>
```

```html
<!-- Referer must contain the target host: put it in the query, send the full URL -->
<meta name="referrer" content="unsafe-url">
<script>history.pushState("", "", "/?target.com"); document.forms[0].submit()</script>

<!-- GraphQL mutation as a top-level GET (works under SameSite=Lax) -->
<script>location = "https://target.com/graphql?query=" +
  encodeURIComponent('mutation{updateEmail(email:"attacker@evil.tld"){ok}}')</script>
```

Run it from an origin that is cross-site to the target: save it under
`/workspace/pocs/`, serve with `python3 -m http.server 8088 -d /workspace/pocs`,
and open `http://127.0.0.1:8088/poc.html` in the browser tool while logged in as
your victim account. Then reload the victim's settings page and capture the
changed state. (`127.0.0.1` is a different site from `target.com`, so SameSite
applies exactly as it would for a real attacker page.)

## Real-world patterns

`search_disclosed_reports(query="csrf <action>", vuln_class="csrf")`:

- Shopify #807924 — CSRF connecting PayPal as payment provider.
- HackerOne #1727221 — improper CSRF token validation exposing linked accounts; #170552 — Slack integration setup without CSRF protection.
- Khan Academy #419891, #442901 — CSRF leading to account takeover of social-login accounts.
- Logitech #1046630 — OAuth CSRF bypass with a null byte in `state`.
- X/Periscope #583987 — CSRF through a mobile deep link.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_disclosed_reports` for the full write-ups):

- **GraphQL over GET.** Mutations accepted through GET skip the CSRF header check.
- **Integration connect flows.** "Connect Slack/GitHub" OAuth flows without `state` bind the attacker's integration to the victim's account.
- **Mobile deep links.** App URL schemes (`app://user/123/follow`) perform actions with no confirmation.
- **SAML RelayState and post-login redirects.** CSRF-style chains that carry tokens to attacker URLs.
- **Onboarding forms.** Sign-up and partner onboarding forms that never verify the authenticity token.

## Proof standard (Baz)

- Hosted PoC page + browser-tool run as the victim (second account): the state change visible in the victim's account afterwards.
- Cookie attributes (`SameSite`) and the absent/ignored token shown in the captured request.
- If a defense exists, name the exact condition that beats it (content type, method override, null/absent Origin, Lax+POST window, sibling subdomain) and the browsers the PoC works in.

## Triage reality

- Rejected: logout CSRF, CSRF on non-sensitive actions (newsletter, language), forms already protected by `SameSite=Lax/Strict` cookies with no GET path, login CSRF without a chain.
- Paid: email/password/2FA change, payment/payout settings, OAuth linking, admin actions, data deletion.
## Tells from disclosed reports
- **What pays:** protection disabled or bypassed across a whole console (GitHub Enterprise $10k, Stripe dashboard), Argo CD CSRF leading to cluster compromise, GraphQL mutations via GET, WebSockets without an Origin check, integration "connect" flows where `state` isn't bound to the user (HackerOne Slack $2.5k), OAuth/OIDC login state broken.
- **Mobile deeplinks perform actions** without confirmation (Periscope follow).
- **CSRF plus self-XSS or upload** chains to stored XSS (CS Money).
- Generic "logout CSRF" or non-sensitive forms pay nothing.
- **Remove the token, don't just change it.** ownCloud threw no CSRF error when the `requesttoken` header was absent; HackerOne login and Shopify Partners accepted a missing or wrong `authenticity_token`. Test four variants: token removed, empty, another user's, and the header dropped while the cookie stays.
- **The callback tells you the answer.** Nextcloud's OIDC callback, on a `state` mismatch, returned JSON containing the expected `state`. Send a wrong `state` or nonce and read the error body.
- **Login-provider migrations drop protections.** Flickr's account-deletion form lost its CSRF check when it moved from Yahoo login to its own. After any SSO or identity change, re-test destructive forms (delete account, change email, disconnect).
- **Pre-confirmation endpoints.** Khan Academy's `/signup/email` changed the email of an unconfirmed account with no CSRF check, so a new user visiting the attacker's page lost the account. Test email change and profile edit *before* confirming the account.
- **"Connect your X account" is account linking.** Discourse's Yahoo OpenID connect and Rockstar's Facebook link had no CSRF token, so the attacker's social account got linked to the victim's and could then log in. Stop the flow before the final callback and make the victim's browser send it.
- **State-changing GETs.** Acronis Academy deleted contact details with a plain GET link. Any GET that changes data is CSRF-able from an `<img>` tag, with no SameSite protection.
- **A compromised sibling site is a CSRF source.** Argo CD's PoC ran on an attacker-controlled subdomain (via stored XSS) of the same site, so SameSite=Lax didn't help. When you have XSS on any subdomain, try it against internal-but-same-site apps.
- **The CSRF filter is often keyed on the path, so vary the path.** Basecamp's OAuth `POST /authorization` checked the token, but `/authorization.json` and `.xml` did not (Rails format-based skip). Twitter checked only the exact `/i/cards/api/v1.json`, so `/v1` without the extension went through. GitHub Enterprise's management console fell to a path traversal that dodged the CSRF middleware ($10k, CVE-2022-23732). Try `.json`/`.xml` added or removed, a trailing `/`, `;x`, `/x/../action` and case changes on every protected route.
- **An Authorization header switches the app into "API mode" with no CSRF check.** ownCloud skipped the token whenever `getHeader("Authorization")` was non-null, and an absent header came back as `""`, so every form POST worked (#2041007). Shopify's admin API accepted form-encoded bodies and `_method` with no token once the browser had cached HTTP Basic credentials from the private-app example URL. That was enough to create webhooks and edit themes. If the app offers Basic auth or API keys, log the victim's browser in that way, then forge plain form POSTs.
- **Content-type checks that match a substring.** Grafana (CVE-2022-21703) and Argo CD ($4,660) wanted JSON but still parsed simple requests. `fetch(url,{method:'POST',mode:'no-cors',credentials:'include',headers:{'Content-Type':'text/plain; json'},body:JSON.stringify(d)})` stays preflight-free and passes a "contains json" check. Also try `text/plain;application/json`. Run it from a same-site origin when the cookie is Lax.
- **Converting JSON to a form keeps nested objects as strings.** TikTok Shop dropped the `CsrfToken` header, switched to `x-www-form-urlencoded` and sent nested fields as JSON-string values (`componentContents='[{"id":"..",...}]'`). UniFi read a whole JSON command from one form field (`json={...}`). A JSON-only API that accepts forms is the most common paid pattern in this class (~15 reports, DoD ATO $500, UPchieve site-wide).
- **Double-submit cookies fall to any cookie write.** If the server only compares the body token with a cookie (Mozilla #2513333 accepted `csrfmiddlewaretoken` = the `csrftoken` cookie value), set both yourself. Django/Instagram/Twitter fell this way: the attacker's Referer path landed in Google Analytics' `__utmz` cookie, and Django's cookie parser treated `]` and `,` as separators (`__utmz=x]csrftoken=attacker`). CRLF header injection, a sibling subdomain or cookie tossing also work.
- **Read the token cross-origin with a script include.** Bumble's OAuth `state` (`rt`) sat in a cookie-authenticated service-worker JS file. `<script src=.../chrome-service-worker.js>` exposed `url_stats`, and the attacker then linked their Google account to the victim's → ATO. Grep JS, JSONP and CSV responses (PayPal Xoom XSSI $3,500, HackerOne CSV-as-JS) for per-user tokens.
- **Tokens leak through URLs, caches and third parties.** Shopify Apps put `authenticity_token` in the post-login redirect URL, and that page loaded the app developer's Google Analytics. Robocoin echoed `_csrf` into a GET URL on error. Discourse served the `csrf-token` meta tag on `/u/x.css` with no cache headers, so a Cloudflare cache stored it (web cache deception, see `cache_poisoning`). Search proxy history for the token value outside POST bodies.
- **The app's own JS sends the token off-origin.** rails-ujs attached `authenticity_token` to `<a data-method="post" href="https://attacker">` and to `data-remote` forms on any origin (HackerOne $2,000, Rails CVE-2015-1840 and a regression). With HTML injection but strict CSP, inject such a link. GitLab built XHR URLs from `location.pathname`, so a namespace path starting `//attacker.com/` made the request absolute and sent `X-CSRF-Token` to the attacker.
- **Client-side path traversal is CSRF with the token attached.** HackerOne's `invitation_token=/../../test` made the SPA fetch `/test.json`. LINE Developers Console and ok.ru's `st.rtu` return parameter did the same. Nextcloud Desktop's `nc://open/...?token=../../../ocs/v1.php/cloud/users` sent an authenticated POST that created an admin. Find IDs taken from the URL and joined into fetch paths, then point them at a state-changing endpoint (`client_side_path_traversal`).
- **Odd token values pass weak comparisons.** Zomato accepted `X-CSRF-TOKEN: undefined` (a client-side bug made that the normal value). Phabricator compared HMAC tokens with PHP `==`, so `0` matched `0e…` hashes (`type_juggling`). Veris stored a user-supplied token in the cookie (token fixation). Rails per-form tokens could be derived from one leaked global `authenticity_token`. Try `undefined`, `null`, `0`, `[]` and your own value.
- **"Tokens" that never change, or that don't belong to the session.** Shopify's PayPal-connect GET relied on a fixed per-store `merchantId`, so a former staff member could replay it forever. Badoo's photo-import link token worked for any user and re-linked Facebook → ATO. A Shopify domain-transfer link emailed to the attacker, rewritten onto `victimstore.myshopify.com` inside an `<img>`, moved the attacker's domain and DNS into the victim's store. Retarget emailed and one-time action links at the victim's host or account.
- **Attacker-started integration links.** In HackerOne's Tray.io integrations, the attacker generated the `oauth2/auth?csrf=..&session=..` URL in their own session and sent it to a victim. When the victim clicked it, the victim's GitHub got attached to the attacker's program. If GitHub had already authorized the app, no consent screen appeared (#1727221). This is the reverse of normal account-linking CSRF: test it on every "connect X" flow.
- **CSRF on the OAuth consent page means full API access.** Register your own OAuth client, then forge the "Authorize" POST (Periscope `/oauthAuthorize`, Basecamp `/authorization.json`). The victim's token goes to your app with no click, which is better than a single forged action.
- **Prompt-skipping flags and email CTA links.** Snapchat's `type=SNAPCODE` showed a prompt and `type=SNAPCODE_NO_PROMPT` did not. LinkedIn's `/comm/mynetwork/...` email-tracking links followed or invited someone on GET with no confirmation (two reports). Look for `confirm=`, `prompt=`, `skip_`, `mode` parameters and for links from notification emails.
- **Multi-step CSRF reaches ATO when one step isn't enough.** Change the security answer, then use it in the reset flow (GSA AutoChoice, DoD). Add a 2FA phone number, then auto-submit the SMS code the attacker received (Slack $500). Set a password on a social-login account that has none, where no current password is asked (Khan Academy). Use chained hidden iframes or sequenced `window.open`.
- **SPA routes that act on load are top-level GET CSRF.** Mavenlink created a template when `/project_templates#new` loaded, so `window.open()` was the whole exploit. Lyst chained `return_url=/action/1?return_url=/action/2` to repeat a GET action. Top-level navigations carry Lax cookies.
- **Origin and Referer regex bypasses.** CS Money accepted the Referer `https://new.cs.money{.attacker.com` (Safari resolves `{`/`}` in hostnames). socket.io's origin allow-list could be bypassed with backtick and `$` characters (CSWSH). TikTok Webcast accepted requests with no `Origin` at all ($2,500).
- **Local daemons and appliances are high-value CSRF targets.** Monero's `monerod` JSON-RPC on localhost took cross-origin form posts with no Origin or content-type check, which can call `sendrawtransaction`. GitLab's GDK `letter_opener` deleted files. Ubiquiti AirOS, EdgeOS and UniFi allowed firmware or config-backup restore via CSRF, giving operator → root. GoCD allowed a `cruise-config.xml` overwrite. Look for config import/restore and plugin or app install (Nextcloud `GET /core/apps/recommended`).
- **Use CSRF to deliver other bugs.** WordPress Press This (`press-this.php?u=`) turned admin-only CSRF into SSRF to internal `ip:port`. POST-only reflected XSS and settings-stored XSS (Rockstar `set.php`, many DoD reports) become exploitable through an auto-submitting form. For lasting impact, forge things that keep working afterwards: webhooks to your server (Shopify), API keys, email forwarding, admin invites (Grafana `/api/org/invites`).
- **Login CSRF only pays with a chain, but there are many ways in.** Email-confirmation and password-reset links log in whoever clicks them (HackerOne, Weblate). An API that echoes a `session_id` body field into `Set-Cookie` does too (Unikrn). So do QR-login approval (TikTok) and OAuth1 callbacks with no state (Phabricator, Factlink).
- **Verb split on one route.** The POST form carried the token but the same URL via GET did the work (Shopify #103351, Chaturbate #396338, Airflow CVE-2023-49920 DAG trigger, Nextcloud #1403614, Weblate #223333 API-key reset). Elastic #1477050 found "find_or_create" GET endpoints that write; grep source for GET routes that mutate, and replay every protected POST as GET with the same params.
- **Legacy and plugin handlers lack the check.** A deprecated WordPress AJAX action still registered with no nonce (#881855) and a WP plugin AJAX action (Uber #125594) let a forged request inject JS into posts as admin. Look for old routes, plugin endpoints and `wp_ajax_*` actions beside the protected ones. One endpoint skipping the JSON-only rule is enough (Stripo #753386).
- **Reference IDs from the URL bind victim to attacker objects.** PortSwigger's payment page took the order id over GET, so the victim paid the attacker's order (#186862). Concrete5 accepted an empty old-password field on password change (#152052). Test blank and attacker-chosen IDs in confirm/pay flows.
- **Impact when there is no data to steal: persistent DoS.** CSRF that adds a gift certificate that breaks checkout forever (Teavana #206319) or sets a value that breaks login (Uber #624645) was accepted. Mention it when the action can't be undone from the UI.
- **What triage closed as N/A or informative:** scanner output saying a form has no anti-CSRF token, logout, newsletter or signup forms, "token doesn't rotate", "CSRF cookie lacks HttpOnly", "token is stored in a cookie", Flash/`crossdomain.xml` 307 tricks (dead), and Chrome-only PoCs that Lax-by-default later killed (Rockstar). PoCs that work only in Firefox or Safari were still triaged as high (Starbucks JP).
