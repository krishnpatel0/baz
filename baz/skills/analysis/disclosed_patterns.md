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
