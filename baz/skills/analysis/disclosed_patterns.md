---
name: disclosed_patterns
description: How paid hunters actually find critical bugs, distilled from reading the 15k disclosed reports in the local library. Where criticals live, the small tells that point at them, the move each tell suggests, and how weak primitives become proven impact.
---

# Disclosed Patterns: Tells, Leads and Moves

> Distilled from the 15,219 disclosed reports in the local library: the top-paid reports in every class read in full, plus every title mined for recurring vectors.
>
> This is not a checklist. It is what experienced hunters *notice* and what they do next. Use it to sharpen your eye while you explore. When something on the target matches a tell, write it down as a lead and chase it.

## How the paid reports were found

Almost every critical in the library follows the same arc:

1. **Understand one feature end to end.** What data enters, where it goes next, who else sees it, and which other component touches it (parser, CLI tool, cloud API, cache, another tenant).
2. **Notice a tell.** A field the UI doesn't send, a response with more than the UI shows, a URL-shaped value, a second way into the same action, a check done only in the browser.
3. **Form a hypothesis and test the smallest version of it.** Change one thing and compare against a baseline from your own second account.
4. **Look for the sibling.** The same parameter on other endpoints, older API versions, the mobile API, GraphQL versus REST, the embed or widget flow, the "fixed" path with a new encoding.
5. **Chain until it matters.** An open redirect alone is low; an open redirect inside an OAuth flow is account takeover.
6. **Prove it concretely between your own accounts.** Show another tenant's record, a file read, a session taken over, a token used for one harmless call. Theoretical reports get closed as "no impact".

Record each tell as a lead the moment you see it (`create_note`, category `findings`, tag `lead`): what you saw, where, and the next thing to try. Leads are the work queue. A lead is done only when it reached impact or a clearly understood dead end, and you write down which.

## Ask the library about your exact situation

The local library holds 15k real HackerOne reports and a payload reference. Use it when you start on a feature, when an idea stalls, and before filing:

| Need | Call |
|---|---|
| How others broke this kind of feature, parameter or technology | `search_disclosed_reports(query="<feature/param/tech>", vuln_class="<class>")` |
| The full steps of one close match | `get_disclosed_report(report_id)` |
| Payload and bypass variants for a context or filter | `search_payload_reference(query="<context>", topic="<class>")` |

Good queries name the *feature* ("project import", "invite accept", "avatar from URL", "SCIM", "fee discount", "markdown reference") or the *technology* ("Cognito", "Sentry", "Kroki", "FFmpeg HLS", "sift"), not just the class. The results are ideas to try, never evidence about this target.

## Where the criticals live

These features produced most of the top-paid web bugs. When the target has one, it deserves a dedicated, patient look.

| Feature | Why it breaks | Typical outcome |
|---|---|---|
| **Import, export, migration, bulk import, templates, clone or duplicate** | Restores an attacker-written object graph: foreign keys (`issue_ids`), URLs (`remote_*_url`), archives with symlinks, file paths | Other tenants' private data, arbitrary file read, SSRF, RCE |
| **Upload → preview, thumbnail, convert, metadata strip, PDF or report generation** | Hands your bytes to ImageMagick/Ghostscript, ExifTool, FFmpeg, librsvg, LibreOffice or a headless browser, which pick the format from *content*, not extension | RCE, local file read (FFmpeg HLS), SSRF, memory leaks of keys |
| **Markdown, rich text, BBCode, wiki or diagram renderers** | Every extension (references, emoji, mermaid, kroki, quick commands) is a separate parser | Stored XSS in the main origin, sometimes file read or RCE |
| **Identity binding: signup, invite accept, SCIM/SSO provisioning, email change, reset, social login, account linking** | Each path that can bind an email or identity to an account is only as strong as its weakest step | Account takeover, org takeover, pre-claimed accounts |
| **Membership and roles** | Role is a writable field on the membership resource; sub-accounts inherit; removal doesn't revoke | Privilege escalation, org takeover, access after removal |
| **Money and limits: coupons, fee discounts, gift cards, wallets, referrals, trials, payouts, approval states** | One-time actions that can be replayed or raced; prices and states the client sends | Free money, unlimited credit, skipped payment or review |
| **Integrations and "Connect X" flows (OAuth apps, Slack/GitHub/Jira, webhooks)** | `state` not bound to the user, trusted-by-default apps, tokens visible to the wrong role | Account linking to the attacker, token theft, SSRF |
| **Share, preview, public-link and invite tokens** | Generated without permission checks, valid on more endpoints than intended, survive revocation | Viewing protected content, write access via a read link |
| **Search, filter, export, autocomplete and listing endpoints taking a tenant or org id** | Authorization checked on the page, not on the query | Cross-tenant data dumps |
| **GraphQL** | Every field on every type and every mutation is its own authorization decision; undocumented operations exist | IDOR, private field disclosure, mutations without permission |
| **Caches and CDNs** | The cache and origin disagree on the URL or headers | Cache deception (PII and CSRF tokens), poisoning (stored XSS, DoS) |
| **Anything that takes a URL** (webhooks, avatars from URL, RSS, iCal, OpenAPI import, link previews, PDF from URL, file-storage proxies) | A fetcher you control | SSRF to internal services or cloud metadata, file read via `file://` |
| **CI/CD, build and package config** | Untrusted code runs with secrets; internal package names resolve publicly | RCE on build servers, secret theft |
| **Exposed internal services and leaked credentials** (Jenkins, Grafana, Kibana, Zeppelin, Presto, Actuator, debug bars, `.git`, public repos, CI logs) | Forgotten or default-open | Direct compromise; prove it with one harmless authenticated call |
| **AI features** (assistants, summaries, triage bots, MCP servers) | The model reads attacker text and holds tools or data | Prompt injection, data exfiltration, tool misuse |

## Tells and the move each one suggests

| You notice… | Try… |
|---|---|
| A JSON response with more fields than the UI shows (tokens, emails, internal ids, flags) | Read every write, preview and error response. Over-serialised models leak secrets (runner tokens, invitee emails). |
| A request body with ids or state the UI fills in (`status`, `role`, `approved`, `price`, `plan`, `verified`, `owner_id`) | Resend it with values the UI would never send: approval and state flips, role up, price down, someone else's owner id. |
| A structured object accepted on create, update or import | Add model fields the form omits: `*_ids`, `owner_id`, `org_id`, `role`, `template_id`, `remote_*_url`, `is_admin`. |
| An id visible in a share link, profile, notification or URL | Feed it to *your own* write actions: delete, edit, like, report, move, export. |
| A control that blocks you (2FA requirement, permission, "email not verified") | Find another door into the same action: embed or widget form, mobile API, older `/v1/`, GraphQL vs REST, batch endpoint, invite or import flow. |
| An endpoint that was fixed before (or a "known issue") | Same check, new path: sibling endpoints, encodings (`%2f`, double encoding, unicode), other HTTP methods, other clients. |
| A field holding a URL, hostname or path | `file://`, internal IPs, cloud metadata, redirects to internal, other schemes, IP formatting (decimal, IPv6-mapped). |
| A value that ends up in a command (git ref, filename, branch, image name, hostname) | Leading `-`/`--` (argument injection), then `$(…)`, backticks, `;`. |
| An upload that is processed | Same extension, other content: PostScript/EPS, SVG with XXE or script, DjVu for ExifTool, `.m3u8` HLS playlist, ZIP/TAR with symlinks or `../`. |
| A filter, sort or query argument that takes JSON or a string passed to a search engine | Operator keys: `$where`, `$ne`, `$regex`, Elasticsearch `script`, `_source`, ORDER BY expressions. |
| Opaque parameters (base64, JWT, hex, encoded JSON) | Decode, edit a field inside (ids, SQL, flags), re-encode. Injection often hides inside. |
| A signed session cookie (Flask `.eJ`, JWT HS256, Rails `--`, Laravel) | Try known and weak secrets with `badsecrets` (installed: Flask, Rails, Django, Laravel, JWT, ASP.NET), `jwt_tool`, or `john` with `/opt/wordlists/passwords/jwt-secrets.txt`. A forged session means full compromise. |
| A composite key `id-token`, `id:secret` | Empty right-hand side (`1-`), `null`, `0`. |
| OTP, reset or invite codes | `0000`/`000000`, empty, reuse of an old code, other users' codes, attempt limits, codes valid across accounts. |
| A verify, confirm, redeem, accept or claim step | Replay it, then race it in parallel against a state change (single-packet attack). |
| Auth-adjacent requests carrying `user_id`/`email`/`account` in the body | Swap in the other account's identifier while keeping your session (logout, OTP, delete, device registration). |
| Social or OAuth login | A token issued to a *different* client; `aud`/`iss`/`email_verified` handling; `response_type`/`response_mode` switching; `redirect_uri` path traversal or subdomain tricks. |
| The app uses Cognito, Firebase, Auth0 or Supabase | Call the provider API directly with the user's token: change email or attributes, sign up when signup is "disabled", read open Firestore or Storage rules. |
| Any redirect parameter (`next`, `return_to`, `redirect_uri`, `RelayState`) | `javascript:`, `//evil`, `/\evil`, `@evil`, trailing-dot, then use it to leak OAuth codes or tokens. |
| Allowed redirect or `postMessage` origins include `*.company.com` | Find a subdomain you can make leak its URL (open redirect, user content, XSS, analytics, takeover-able CNAME). |
| A cookie value reflected in the page | Find any way to set that cookie cross-site: a query parameter that sets cookies, a cookie-writing endpoint, CRLF, a sibling subdomain. |
| Third-party widgets (Swagger-UI, Marketo, Wistia, Convertro, chat, docs platforms) | Known DOM-XSS gadgets: `?configUrl=`/`?url=` on old Swagger-UI, insecure `message` listeners. |
| A CSP `report-uri`/Sentry DSN, WebRTC TURN servers, a GraphQL `source`/`url` argument | SSRF entry points (Sentry source scraping, TURN relay to internal addresses). |
| Bucket URLs in responses or JS (S3, GCS, Azure) | Listing, other users' objects, write access. |
| Host header or X-Forwarded-Host reflected in links or redirects | Password-reset poisoning, OAuth redirect hijack, cache poisoning. |
| The cache treats paths differently from the origin (`\`, `;`, `%2f`, extensions) | Cache deception for authenticated pages, poisoning of shared responses. |
| Multiple front ends (CDN → proxy → app) | Request smuggling (CL.TE, TE.CL, H2 downgrade). A desync becomes credential capture. |
| WebSockets | Origin not checked (cross-site WebSocket hijacking), authorization per message. |
| A privacy toggle or limit | Test the same lookup through other flows (signup "already exists", reset, invite, contact sync, mobile API). Recheck the toggle after email, phone or plan changes. |
| Leaving, ban, downgrade or revocation | Replay old object URLs, API keys, sessions and OAuth grants afterwards. |
| Debug or admin surfaces (Actuator, Werkzeug, PhpDebugBar, Telescope, `/admin` unlinked) | Unauthenticated access, then a harmless proof of control. |
| Internal package names in source maps, lockfiles or errors | Dependency confusion: are the names unclaimed on npm, PyPI or RubyGems? Report it; don't publish without permission. |
| An LLM reading user content | Indirect prompt injection with hidden text (Unicode tags, HTML comments); what tools or data can it reach? |

## Turning primitives into impact

Programs pay for impact. These chains turned low findings into criticals:

| Primitive | Chain into | Result |
|---|---|---|
| Open redirect on an allowed OAuth redirect domain | Steal `code` or `access_token` (response_type switch, fragment leak) | Account takeover |
| Cookie-setting endpoint or sibling-subdomain control | A cookie reflected unescaped on the main domain | XSS then ATO |
| Self-XSS | Login CSRF, or a CSRF-able upload or filename field | Stored or reflected XSS on others |
| Blind SSRF | Any data channel back (`og:title`, size, status, timing, image dims), internal services, metadata | Internal access, cloud keys |
| IDOR needing an unguessable id | Another feature that leaks the ids (search, notifications, exports, share links) | Mass data access or deletion |
| Cache key confusion | An authenticated page with PII or a CSRF token | Data theft, then CSRF |
| XSS anywhere on a sibling origin | Cookies scoped to the parent domain, `postMessage` trust, OAuth allow-lists | ATO on the main app |
| Leaked credential | One harmless authenticated call showing scope | Proven compromise instead of "theoretical" |
| Race on verify or redeem | An identity-binding or money flow | ATO or unlimited credit |

## Proving it, and what gets rejected

- **Proof that is accepted:** your account A reads, changes or deletes account B's data; a file from the server; a request executed as another user; a token used for one minimal call; a page rendering script in the target's origin.
- **Rejected:** no demonstrated impact (the most common reason by far), scanner output, self-XSS alone, missing headers, SPF/DMARC, TLS configuration, version banners, clickjacking without a sensitive action, rate limits on non-secret actions, out-of-scope hosts.
- **Never:** use other real users' data beyond the minimum to prove it, run DoS, or brute-force real accounts. Stop at the smallest convincing proof.

## Tells from disclosed reports

Cross-class moves from the long tail of reports that fit no single class. Each is a small tell plus the next probe.

### Identity and account state
- **Email-security scanners click links for you.** A corporate mail gateway that pre-fetches links will "verify" an address you don't control if you can get the link sent there, which can unlock domain-based SSO or org join (HackerOne, $2500).
- **A second API plane can change identity without the checks.** POS, staff, partner or admin GraphQL proxies sometimes update an email unverified, and an account-merge step that trusts the verified flag then hands over the account (Shopify #867513). Look for any "combine accounts" or "create ID" flow.
- **Pre-account hijack.** Sign up with the victim's email, enable 2FA or set a password before verifying, and the real owner stays locked out after reset (Omise #699200). Also check that a pending email-change link dies when a later change happens (Mattermost #1114347).
- **Deleted or recycled identifiers.** A freed username or user id that a new signup can claim may inherit old chats and shares (Nextcloud, $1000). Usernames `.`, `..` or with a trailing `%0a` have both spoofed users and made user deletion wipe the data directory (Nextcloud #220385, Phabricator #3921).
- **Enabling an alternate login silently weakens the first.** Turning on Google Apps login dropped 2FA (Shopify, $1500); the ROPC `/oauth/token` path skipped new-IP email verification (GitLab #2676025). Test every way to authenticate after changing one.
- **A one-time confirmation id stays valid.** Mobile-authenticator `request_id`s and project-addition requests worked again after use, minting several API keys or working for other users (Valve #2270633, Semrush #319480).
- **Device-code style flows are phishing primitives.** Start the flow yourself, then send the victim the approval URL labelled with a trusted client name (Nextcloud Login Flow v2 #1169033).
- **Login CSRF through OAuth.** Run the provider flow, drop the final redirect, and give the victim your callback URL so they land in your account (Mixmax #233379).
- **Revoking is rarely complete.** Check that sessions survive password change or MFA enable, that collaborator or staff access survives a partner's email change, that an uninstalled app's preview token still works, that tokens re-authorize after another collaborator acts (Vercel #3852102 $1026, Shopify #870001, #915940).

### Confused deputy and shared state
- **Point an integration at another tenant's id.** Creating a CASB or app integration with someone else's tenant or installation id (try uppercase UUIDs to defeat uniqueness checks) works when the server doesn't bind it to the caller (Cloudflare #1952124 $3300, #2094346). Reusing a connection id from any public doc let a Coda user fire another user's GitHub OAuth connection (#676581).
- **Drop the identifier and see what the server defaults to.** Removing the order id from a digital-download request returned the newest order of any shop (Shopify #1044285, $2900). Same for an empty order number, or an array of numbers, in order-lookup chats (#1017576).
- **Server-to-server endpoints trust the caller.** A federated share recipient could post `RESHARE_CHANGE_PERMISSION` to raise its own rights (ownCloud #1990443 $500). Federation, webhook and "add to my cloud" endpoints often skip the brute-force limits the main login has (Nextcloud #1192144).
- **A role object is writable in ways the UI doesn't allow.** Adding `"FULL"` to a limited role's permission array propagated full access to every member (Shopify Plus #1088159). A low-permission staff user could grant itself POS through a mutation the menu hides (#1018094). Hidden menu items still serve their URL (Rockset billing #946384).
- **Server-side automation skips per-object checks.** Commit-message autoclose, flows by removed staff, and "shortcut to a deleted file" all act on objects the user could not touch (Phabricator #220909, Shopify Flow #3628961, Lark #1463028).
- **Old clients overwrite new settings.** An outdated app saves the whole settings object and flips a privacy toggle back (Twitter #664038).
- **Alternate output paths apply a subset of the rules.** PDF and CSV export, payments pages, `/api/atv/clip/ID`-style TV clients and "valid vote count" shortcuts may ignore privacy or password gates (H1 exportReportPdf #3577216, Vimeo #145467).

### URL, host and redirect tricks
- **Trailing dot and invisible characters beat deny-lists.** `shop.example.com.` attached to another customer's CNAME served content on their domain (Shopify #1086108 $3100); a trailing dot beat Slack's blocked previews ($1000); U+3002, `%00` and U+180E slipped link or name filters (Twitter $560, #785243).
- **Host-parser differentials.** `http://[example.com]:80` bypassed Stripe's Smokescreen deny list; `%2F` in a host and `https://[ab.be%google.com]/` made curl connect elsewhere; `http://example.com#@evil.com/` fooled Ruby URI; `evil.c℀.victim.test` splits into another host in Node `url.parse` (#1528242, #1565619, #688048, #341634, #678487). Use these against any allowlist validator.
- **Redirect validators die on `\` and newline.** `authorize_callback=https://%0Agoogle.com\@x.twitter.com` redirected off-site (Twitter #294867).
- **Double slash or `;` reaches gateway-gated routes.** `POST //api/v2/…` skipped a regional restriction (Exness #1829170); a `;` separator in an embedded URL injected extra parameters (H1 #298265).
- **Header size and duplicate headers.** Reflecting a parameter into a header with 7000+ bytes made the server discard the response and rebuild one with your injected header (Twitter #53843). An image proxy that passes through a response with two `Content-Type` headers (image plus text/html) served attacker HTML on the proxy domain (Shopify #1267677). An app-proxy backend returning `X-Accel-Redirect` reaches nginx `internal` locations (#1027873).
- **Auto-routing exposes every public method.** CodeIgniter-style `/Class/method/arg` made helper methods an SSRF (data.gov #895696 $300).

### Takeovers and trust in third parties
- **Dangling targets.** Released EC2 IPs (cycle elastic IPs to claim), unclaimed S3 buckets, GitHub apps or social handles linked from docs, `*.mozaws.net`, `herokudns` CNAMEs. Shared-IP hosts such as GitLab Pages let anyone attach any domain whose A record points at them, so ~1950 domains were claimable (GitLab #296907, Zego #1180697, Khan #1777077). Custom-domain features that attach before zone verification gave r2.dev takeover (Cloudflare #1700276 $1125).
- **A company link redirecting to a third-party app** inherits that app's bugs (Twitter reverb #158148).
- **Config files processed in build environments.** Static-site `_redirects`/`_headers`, YAML-only validation with the value fed through a CI variable, and integration config fields like `sql_proxy_version: ../bucket/system?a=` all reached files or RCE (Cloudflare Pages #1570874, GitLab #409395, Airflow #1895277 $2400).
- **Fix bypass lives next to the fix.** Cosmos patched div-by-zero but exponent overflow still panicked ($15k, #3018307); a case change defeated a UUID uniqueness fix. After any "fixed" report, hit the same operation through another input.

### Business logic
- **Fractional or wrapped quantities.** `seats: 1.1` was ceiled for access and floored for price (Krisp #1446090); negative width wrapped to huge unsigned (Flickr #1755552); an illegal vote id counted as "has voted" and revealed hidden results (Phabricator #434116).
- **Limits enforced only in the UI.** Dev-store password page removal via GraphQL `PreferencesSave` (Shopify #965510); billing page for members; 2FA-required programs accepting a collaborator without 2FA (H1 #2575079).
- **Unbounded codes.** Coupon-check APIs, SMS/voice validate calls with a loosely formatted `sid` (`2fa_<id>_anything`), and lockout counters all turn into brute force, SMS bombing or targeted lockout (Infogram #288846, VK #64963, Reddit #1582778).

### Chains worth remembering
- **Sanitized HTML plus the app's own JS.** Markup that survives DOMPurify can still carry `data-*` attributes read by the app's event delegation, which then fires arbitrary POSTs as the victim (GitLab #1409788, #1533976).
- **Message markup spoofing.** Chat-link syntax `<http://evil|http://example.com>` through the API, client-supplied embeds on post create, and a hidden first message (`customClass`) to impersonate a user (Slack #481472, Mattermost #2541027, Rocket.Chat #1379645).
- **Browser extensions as bridges.** A page `postMessage` handled by a content script that forwards to the background page runs fetches with extension cookies (Grammarly #389108, #395729). Extension-internal URLs readable from a page (`moz-extension://UUID/…`) also fingerprint users (Bitwarden #337189).
- **Parallel API planes skip controls.** AWS bedrock-mantle and non-production endpoints skipped IAM deny and CloudTrail (#3702072, ~20 sibling reports), so enumerate every API host of a service, not just the documented one.
