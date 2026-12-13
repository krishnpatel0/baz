---
name: idor
description: IDOR/BOLA testing for object-level authorization failures and cross-account data access
---

# IDOR

Object-level authorization failures (BOLA/IDOR) lead to cross-account data exposure and unauthorized state changes across APIs, web, mobile, and microservices. Treat every object reference as untrusted until proven bound to the caller.

## Attack Surface

**Scope**
- Horizontal access: access another subject's objects of the same type
- Vertical access: access privileged objects/actions (admin-only, staff-only)
- Cross-tenant access: break isolation boundaries in multi-tenant systems
- Cross-service access: token or context accepted by the wrong service

**Reference Locations**
- Paths, query params, JSON bodies, form-data, headers, cookies
- JWT claims, GraphQL arguments, WebSocket messages, gRPC messages

**Identifier Forms**
- Integers, UUID/ULID/CUID, Snowflake, slugs
- Composite keys (e.g., `{orgId}:{userId}`)
- Opaque tokens, base64/hex-encoded blobs

**Relationship References**
- parentId, ownerId, accountId, tenantId, organization, teamId, projectId, subscriptionId

**Expansion/Projection Knobs**
- `fields`, `include`, `expand`, `projection`, `with`, `select`, `populate`
- Often bypass authorization in resolvers or serializers

## High-Value Targets

- Exports/backups/reporting endpoints (CSV/PDF/ZIP)
- Messaging/mailbox/notifications, audit logs, activity feeds
- Billing: invoices, payment methods, transactions, credits
- Healthcare/education records, HR documents, PII/PHI/PCI
- Admin/staff tools, impersonation/session management
- File/object storage keys (S3/GCS signed URLs, share links)
- Background jobs: import/export job IDs, task results
- Multi-tenant resources: organizations, workspaces, projects

## Reconnaissance

**Parameter Analysis**
- Pagination/cursors: `page[offset]`, `page[limit]`, `cursor`, `nextPageToken` (often reveal or accept cross-tenant/state)
- Directory/list endpoints as seeders: search/list/suggest/export often leak object IDs for secondary exploitation
- Find undocumented params with `arjun -u <url>` (GET) or `arjun -u <url> -m POST` —
  surfaces hidden filters like `?include_deleted=1`, `?as_user=…`, `?owner_id=…`
  that frequently widen the IDOR surface.

**Enumeration Techniques**
- Alternate types: `{"id":123}` vs `{"id":"123"}`, arrays vs scalars, objects vs scalars
- Edge and numeric boundaries: null, empty, 0, -1, MAX_INT, and exact and adjacent values around each runtime's safe-integer and overflow limits, including decimal and exponent forms
- Duplicate keys/parameter pollution: send raw query strings such as `id=1&id=2` and raw JSON such as `{"id":1,"id":2}` so serializers cannot collapse duplicates. Use conflicting values in both orders to determine parser precedence
- Case/aliasing: userId vs userid vs USER_ID; alt names like resourceId, targetId, account
- Path traversal-like in virtual file systems: `/files/user_123/../../user_456/report.csv`

For gateways, workers, and multi-service APIs, treat authorization as an identity invariant: the object authorized must equal the object read, changed, or exported. Run the representation and duplicate-member matrix even after one variant succeeds. Compare response identity/content, not status alone.

**UUID/Opaque ID Sources**
- Logs, exports, JS bundles, analytics endpoints, emails, public activity
- Time-based IDs (UUIDv1, ULID) may be guessable within a window

## Key Vulnerabilities

### Horizontal & Vertical Access

- Swap object IDs between principals using the same token to probe horizontal access
- Repeat with lower-privilege tokens to probe vertical access
- Target partial updates (PATCH, JSON Patch/JSON Merge Patch) for silent unauthorized modifications

### Bulk & Batch Operations

- Batch endpoints (bulk update/delete) often validate only the first element; include cross-tenant IDs mid-array
- CSV/JSON imports referencing foreign object IDs (ownerId, orgId) may bypass create-time checks

### Secondary IDOR

- Use list/search endpoints, notifications, emails, webhooks, and client logs to collect valid IDs
- Fetch or mutate those objects directly
- Pagination/cursor manipulation to skip filters and pull other users' pages

### Job/Task Objects

- Access job/task IDs from one user to retrieve results for another (`export/{jobId}/download`, `reports/{taskId}`)
- Cancel/approve someone else's jobs by referencing their task IDs

### File/Object Storage

- Direct object paths or weakly scoped signed URLs
- Attempt key prefix changes, content-disposition tricks, or stale signatures reused across tenants
- Replace share tokens with tokens from other tenants; try case/URL-encoding variations

### GraphQL

- Enforce resolver-level checks: do not rely on a top-level gate
- Verify field and edge resolvers bind the resource to the caller on every hop
- Abuse batching/aliases to retrieve multiple users' nodes in one request
- Global node patterns (Relay): decode base64 IDs and swap raw IDs
- Overfetching via fragments on privileged types

```graphql
query IDOR {
  me { id }
  u1: user(id: "VXNlcjo0NTY=") { email billing { last4 } }
  u2: node(id: "VXNlcjo0NTc=") { ... on User { email } }
}
```

### Microservices & Gateways

- Token confusion: token scoped for Service A accepted by Service B due to shared JWT verification but missing audience/claims checks
- Trust on headers: reverse proxies or API gateways injecting/trusting headers like `X-User-Id`, `X-Organization-Id`; try overriding or removing them
- Context loss: async consumers (queues, workers) re-process requests without re-checking authorization

### Multi-Tenant

- Probe tenant scoping through headers, subdomains, and path params (`X-Tenant-ID`, org slug)
- Try mixing org of token with resource from another org
- Test cross-tenant reports/analytics rollups and admin views which aggregate multiple tenants

### WebSocket

- Authorization per-subscription: ensure channel/topic names cannot be guessed (`user_{id}`, `org_{id}`)
- Subscribe/publish checks must run server-side, not only at handshake
- Try sending messages with target user IDs after subscribing to own channels

### gRPC

- Direct protobuf fields (`owner_id`, `tenant_id`) often bypass HTTP-layer middleware
- Validate references via grpcurl with tokens from different principals

### Integrations

- Webhooks/callbacks referencing foreign objects (e.g., `invoice_id`) processed without verifying ownership
- Third-party importers syncing data into wrong tenant due to missing tenant binding

## Bypass Techniques

**Parser & Transport**
- Content-type switching: `application/json` ↔ `application/x-www-form-urlencoded` ↔ `multipart/form-data`
- Method tunneling: `X-HTTP-Method-Override`, `_method=PATCH`; or using GET on endpoints incorrectly accepting state changes
- JSON duplicate keys/array injection to bypass naive validators

**Parameter Pollution**
- Duplicate parameters in query/body to influence server-side precedence (`id=123&id=456`); try both orderings
- Mix case/alias param names so gateway and backend disagree (userId vs userid)

**Cache & Gateway**
- CDN/proxy key confusion: responses keyed without Authorization or tenant headers expose cached objects to other users
- Manipulate Vary and Accept headers
- Redirect chains and 304/206 behaviors can leak content across tenants

**Race Windows**
- Time-of-check vs time-of-use: change the referenced ID between validation and execution using parallel requests

**Blind Channels**
- Use differential responses (status, size, ETag, timing) to detect existence
- Error shape often differs for owned vs foreign objects
- HEAD/OPTIONS, conditional requests (`If-None-Match`/`If-Modified-Since`) can confirm existence without full content

## Chaining Attacks

- IDOR + CSRF: force victims to trigger unauthorized changes on objects you discovered
- IDOR + Stored XSS: pivot into other users' sessions through data you gained access to
- IDOR + SSRF: exfiltrate internal IDs, then access their corresponding resources
- IDOR + Race: bypass spot checks with simultaneous requests

## Testing Methodology

1. **Build matrix** - Subject × Object × Action matrix (who can do what to which resource)
2. **Obtain principals** - At least two: owner and non-owner (plus admin/staff if applicable)
3. **Collect IDs** - Capture at least one valid object ID per principal from list/search/export endpoints
4. **Cross-channel testing** - Exercise every action (R/W/D/Export) while swapping IDs, tokens, tenants
5. **Transport variation** - Test across web, mobile, API, GraphQL, WebSocket, gRPC
6. **Consistency check** - Same rule must hold regardless of transport, content-type, serialization, or gateway

## False Positives

- Public/anonymous resources by design
- Soft-privatized data where content is already public
- Idempotent metadata lookups that do not reveal sensitive content
- Correct row-level checks enforced across all channels
- Empty array / null returned for another user's resource — silent enforcement, not exposure; compare against the owner's view to confirm the data is actually missing rather than just hidden from the response shape

## Pro Tips

1. Always test list/search/export endpoints first; they are rich ID seeders
2. Build a reusable ID corpus from logs, notifications, emails, and client bundles
3. Toggle content-types and transports; authorization middleware often differs per stack
4. In GraphQL, validate at resolver boundaries; never trust parent auth to cover children
5. In multi-tenant apps, vary org headers, subdomains, and path params independently
6. Check batch/bulk operations and background job endpoints; they frequently skip per-item checks
7. Inspect gateways for header trust and cache key configuration
8. Treat UUIDs as untrusted; obtain them via OSINT/leaks and test binding
9. Use timing/size/ETag differentials for blind confirmation when content is masked
10. Prove impact with precise before/after diffs and role-separated evidence

## Probe → signal

Run every probe twice: as the **owner** (control) and as **another user** (test).
Two identities in the browser tools (`browser_*` with separate tabs/sessions) or
two cookies with `repeat_request`. Compare bodies, not status codes.

| Probe | Request shape | Vulnerable signal |
|---|---|---|
| Direct swap | `GET /api/invoices/{B_id}` with A's session | B's data (B's email/name/amount) in the body |
| Write swap | `PATCH /api/users/{B_id}` `{"display_name":"pwn-marker"}` as A | 2xx and B's record shows the marker when B reads it |
| Delete swap | `DELETE /api/items/{B_id}` as A | B's item gone from B's list (use a throwaway item you created as B) |
| Added owner param | `GET /api/me/orders?user_id={B}` or body `{"account_id":B}` on endpoints that normally infer it | B's orders — the "current user" shortcut was overridden |
| Wrapped id | `{"id":[B]}`, `{"id":{"id":B}}`, `id=B.0`, `id=00B`, `id[]=B` | check runs on the scalar, data layer consumes the wrapper |
| Pollution | `?id=A&id=B`, JSON `{"id":A,"id":B}` | the check reads one copy, the query uses the other |
| Version drift | same call on `/v1/`, `/api/legacy/`, mobile host, GraphQL | old surface lacks the fix |
| Method drift | `GET` → `POST`/`PUT`, `X-HTTP-Method-Override` | different handler, no middleware |
| Child object | `/projects/{A_proj}/files/{B_file}` | parent checked, child not |
| Export / async job | start export as A for B's resource, or fetch `/exports/{B_job}` | B's file downloaded |
| Indirect reference | share links, attachments, invite tokens from B used by A | access without being a member |
| Unauthenticated | strip `Authorization`/cookies entirely on each working swap | data returned to nobody — highest severity |

Seed IDs before guessing: list/search/autocomplete, notifications, exports,
websocket frames, JS bundles (`reconnaissance/javascript_analysis`), and
`list_requests` over everything the second user did in the browser.

### Sweep every endpoint at once (Autorize-style)

Reuse saved identities first (`test_accounts action=list`). Browse the app as
B and create one object of every type; collect B's requests from
`list_requests`; replay each with A's session and with no session; flag the
ones where B's unique marker comes back:

```python
import requests, json
A = {"Cookie": "session=<A>"}            # or {"Authorization": "Bearer <A>"}
calls = [  # B's own requests: method, url, json body or None, a value only B's object has
  ("GET",   "https://t/api/invoices/9912", None, "b-invoice-marker"),
  ("PATCH", "https://t/api/notes/551", {"title": "baz-idor-probe"}, "baz-idor-probe"),
]
for m, u, body, marker in calls:
    for who, h in (("A", A), ("anon", {})):
        r = requests.request(m, u, headers=h, json=body, timeout=20, allow_redirects=False)
        hit = marker in r.text
        print(f"{'HIT ' if hit else '    '}{who:4} {r.status_code} {len(r.text):6} {m} {u}")
```

A `HIT` on a write is only proven when B re-reads the object and sees the
change. Run destructive verbs (`DELETE`, cancel, transfer) only against throwaway
objects B created for the test.

### Unguessable ids are not a defence

| Id shape | How to get B's id |
|---|---|
| UUIDv1 (`xxxxxxxx-xxxx-1xxx-...`), ULID, Snowflake, MongoDB ObjectId | time-ordered: create one object just before and one just after B's action, then enumerate the range between them (ObjectId: 4-byte time + counter; UUIDv1: 60-bit timestamp, same node/clock-seq) |
| UUIDv4 | find a leak: list/search, public profile, share link, email, notification, GraphQL `node`, export file, websocket frame, error message |
| hashids / base64 / `md5(id)` | decode or recompute from sequential ids (`insecure_randomness`) |
| slug / username | public pages give them away |

Report the leak source with the IDOR; triage rejects "UUIDs, so theoretical"
only when no source exists.

## Real-world patterns

`search_disclosed_reports(query="<object> <action>", vuln_class="idor")` — for
example `query="export download"`, `query="graphql mutation delete"`. Public cases:

- Snapchat #1819832 — delete anyone's Spotlight content remotely ($15,000).
- GitLab #743953 — steal private objects of other projects via project import ($20,000).
- Reddit #1213237 — delete all DMs on RedditGifts.
- HackerOne #2122671, #1969141 — IDOR-based deletion of other users' certifications and campaigns; #2487889 — private report details via `/bugs.json`.
- Shopify #2207248 — IDOR in GraphQL `BillingDocumentDownload`/`BillDetails`.
- Mozilla #3154983 — account deletion through session misbinding.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_disclosed_reports` for the full write-ups):

- **Import manifests.** Imports that accept object ids inside the uploaded manifest (`issue_ids`, nested `attributes`) attach other tenants' objects — two $20k reports.
- **Destructive verbs.** `DELETE` and bulk-delete endpoints check ownership less often than `GET`.
- **GraphQL operations.** Undocumented mutations and queries (billing documents, moderation logs, sender configuration) that skip the permission layer the REST API has.
- **Interacting with hidden objects.** Liking, reporting or replying to a hidden or deleted object by id returns its content.
- **New features, sequential ids.** Recently launched registries and dashboards with incremental ids.

## Proof standard (Baz)

- Two accounts you own, named in the report (attacker A, victim B), each with its own object.
- `evidence_steps`: (1) B's request for its own object (baseline), (2) A's identical request with B's id — `expect` on a value only B's record contains, (3) for writes, B re-reading the object showing the change.
- Attach the `http_exchange_ids` of both exchanges (A's attack and B's baseline).
- State scale: how ids are obtained (sequential, leaked in X, enumerable), and whether it works unauthenticated.
- Name every transport where it reproduces (REST, GraphQL, mobile API) and the tenant boundary crossed, if any.

## Triage reality

- Rejected or downgraded: unguessable UUIDs with no leak source ("theoretical"), objects that are public by design, ids only of your own two accounts with no path to real ids, self-IDOR (A changing A).
- Raises severity: write/delete over read, PII/financial data, cross-tenant (org) boundary, no auth required, ids enumerable or leaked elsewhere.
## Tells from disclosed reports
Hints from the 15k-report library, not rules. Use them to spot leads faster.
- **Ids leak from other features.** Spotlight ids appeared in share URLs and fed a delete mutation (Snapchat, $15k). Look in share links, profiles, notifications, emails, exports and websockets for other users' ids, then use them in *your own* write actions.
- **Search, export and listing endpoints with a tenant parameter** (`/bugs.json` with `organization_id` plus a free-text query) dump other tenants' rows. Check the query, not just the page.
- **The same id type, checked in one form and not another.** File ids were blocked in submit and edit, but accepted in "summary report". Find every feature that accepts that id type.
- **GraphQL operations by name:** `BillDetails`/`BillingDocumentDownload` (Shopify, $5k), mod-log queries by `subredditName`, `AddTagToAssets`. Enumerate operation names from JS bundles and call each with another tenant's id.
- **Actions on hidden objects return them.** Liking a hidden comment by id returned its text. Cheap actions (like, react, report, bookmark) are read oracles.
- **Internal or v3 APIs** (`internal_api`, mobile endpoints) skip the checks the web UI has. New Relic had about ten IDORs and repeated "bypass of fix" reports.
- **Session misbinding.** The account to act on came from the body (`email`, `authPW`, `user_id`) rather than the session (Firefox account destroy, Snapchat OTP logout). Swap identifiers while keeping your session.
- **Removal doesn't revoke.** After leaving a program, team or org, old object URLs still answered. Replay them. Offer and invite ids also stayed valid after demotion, so the user accepted them again to get the old role back (Reddit talk #1656380). Bots and callbacks kept posting into conversations the user had left (Nextcloud #3799010).
- **Read the body of a denial.** Sending `POST /reports/{id}/reference.json` with `{}` returned a 422 "no access" whose `context.subject` held the private report (HackerOne #3862641, $15k). In other cases a verbose 403 named the workspace, or a payment error echoed another user's card last-4 (Mavenlink #283419, Yelp #361984). Diff denied responses against an empty baseline before you move on.
- **An error does not mean nothing happened.** A card-to-card transfer from the victim's `CardNumber` returned an error but still moved the money (Starbucks TH #766437). After every "failed" cross-account write, re-read the victim object.
- **Pull foreign objects into a container you own.** Writes on your own object that take a second id usually check only your object. Examples: attach `media_code`, `tagId` or label ids; add photo ids to your group; move `actionable[]` items to "My Content"; add a secondary user from another account. Then read the foreign object through your container (PayPal #415081, $10.5k; HackerOne `AddTagToAssets` #2633771; Flickr #1737943; CrowdSignal #915127/#915133; GitLab board labels #439729).
- **The URL object is authorized, the body object is used.** Keep your own repo, campaign or client ids in the path and swap only the body field: `owner_id` (GitHub bypass reviewers #3560256), `bannerid` under your own `campaignid` (Revive #3401612), `organization_id` in an invitation.
- **Borrow privilege from a tenant you own.** Make your own org, program, store or trial so you are admin there, and capture the admin-only request. Then swap the tenant id to one where you are only a reader or not a member. A reader sent an admin invitation into the target org this way (Helium #835005), and the same trick worked on HackerOne swag/gateway mutations (#717729, #717716) and Vend #317332. Use a free trial to reach paid-tier endpoints (GitLab Ultimate trial #1372216).
- **Features that take two references.** Compare/diff, merge, clone, recover-to-device and transfer often check only one side. A diff between your repo and a private one leaked its code (GitHub #3124517, $10k). Clone returned a report that a direct GET refused with a 500 (GSA #1505609). Replaying a backup recovery with another org's session moved the backup (Acronis #1901713).
- **Helper services fetch by id with no access check.** Translate, preview, markdown summary, compose-email attachment, auto-reply and report-abuse load the object server-side and echo it back. Examples: TikTok translation API on private videos (#2921830), Rocket.Chat `autotranslate.translateMessage` (#3713682), Lark compose and auto-reply (#1373784). A report on a draft job made the Trust & Safety email reveal who owned it (LinkedIn #1581528).
- **Fixes cover one direction or one transport.** When you know an IDOR was fixed, test the reverse link (tracker→campaign after campaign→tracker, Revive #3780709), the websocket/DDP twin of the REST call (Rocket.Chat #3734326), and the same field nested under `attributes` (GitLab import #767770, $20k).
- **Polymorphic references.** `noteable_type`/`noteable_id`, `commentable_type` and `target_type` let you comment on a foreign private object from a project you control. In GitLab, a note on a victim's private snippet leaked its title and returned a note id you could then edit (#1751258, $1730). Cycle through every type value.
- **A UUID-keyed model can still have an integer key.** GraphQL `node(id: base64("gid://app/Type/123"))` returned UUID-protected embedded forms by integer id, UUID included (HackerOne #447930). Endpoints that take a sequential id and return a UUID (Uber `activateFuelCard` #254151), and old URLs from waybackurls (HackerOne embed forms #2483666, $2.5k), turn "unguessable" into enumerable.
- **Two-part keys with one weak half.** Brute the weak half: ticket `PID` plus a 4-digit `RNo` (DoD #498351), `AddressId` plus a guessable `delivery_subzone` (Zomato #514897, $1500), a token that differs only in an incrementing 5-digit tail (Acronis #1182465), or override links with a fixed GUID and a counter (Kaspersky #469372).
- **The actor's identity in a plain cookie or field.** Swap the actor, not the object. Cookies like `steamid=` or `UID2=` decided whose account was read and written, including password change without auth (cs.money #990878, DoD #1004745/#1004750). Body fields like `fsd_profile`, `responder_user_id`, `user_id` and `idUsuario` made other users attend events, approve requests or apply to programs.
- **Profile and email edits by id lead to ATO.** Try `email`, `RecoveryEmail` and `originalEmail` on any profile update that carries an `id`, then reset the password (Atavist #950881, DoD #847452). Lookups can also leak reset tokens (Rocket.Chat `users.info?userId=` #842625). An admin "edit user" popup's Update button logged straight into the victim's account (CrowdSignal #915114). Moving another account's API application into yours exposed its token (Pressable #1695454).
- **Security objects by id.** Device wipe, app-password permissions, API keys, auth tokens and bot tokens are high impact and rarely scoped. Examples: Nextcloud `authtokens/wipe/{id}` (#819807) and `authtokens/{id}` (#297751), member-role users creating and deleting org API keys (DoD #1628012), a low-privilege user generating a high-privilege user's KIT token (Shopify #909863).
- **Payment instruments and stale prices.** At checkout, swap `credit_card_id`, `CardNumber` or `checkout_ari` (Yelp #391092, Affirm #1323406). Try archived or inactive ids too: an archived price was accepted on a live payment link (Stripe #1328278).
- **Account linking and sister sites.** Linking your billing-portal account to the victim's main account id let the researcher cancel their subscriptions and buy with their card (GitLab customers #674195). A `PHPSESSID` from a sister site on the same DB worked on the main site (Starbucks SG #876300, ATO). Logging out of one dashboard left the twin dashboard's session alive (Cloudflare #1825227).
- **Overwrite by a known storage key.** Imports and uploads that write to a path built from the secret and filename can replace other users' files: GitLab import over public uploads (#534794), an S3 attachment replaced by filename (Shopify #322661), a migration archive overwritten by migration id (GitHub #3506183). This makes a supply-chain backdoor story.
- **Deleted and orphaned objects.** Direct file URLs still served after deletion (Mavenlink #300179, Nextcloud photos #3518758). Orphaned attachments could be re-attached through a draft (HackerOne #1034346). A re-created username inherited the old user's data (Nextcloud Deck #882258). After moving a report to another program, its custom-field values still pointed at the old one (HackerOne #511779).
- **Other representations skip privacy checks.** `/users/<name>/starred.json` showed data the private-profile setting hid in HTML (GitLab #703894). CSV routes like `/reports/x.csv/<USERID>` had no owner check (GSA #1118638). Try `.json`, `.csv` and `?_format=` on every route a privacy setting hides.
- **Assignment and filter fields are oracles.** Assigning a task, message or contact to any user id echoed that user's name and email (Semrush #1816900, 8x8 #879960). A `hackathons[]=<id>` filter applied a private hackathon's date range (HackerOne #663431). Array params on stats endpoints (`orderKeys`, `accounts=`) returned other accounts' figures (MoPub #544329, Exness #1644436).
- **Dead and unreleased endpoints in clients.** Decompile the APK for hardcoded endpoints the app no longer calls (Bykea #3085742). In JS, strip the `hidden` classes to render an unreleased UI and capture its mutations (HackerOne Copilot `DestroyLlmConversation` #2218334). Admin-panel bundles also list endpoints with no auth (DoD #1489470).
- **Mail, connector and settings objects are missing from most test matrices.** Nextcloud Mail `PUT /api/accounts/{id}` had no ownership check, so another user's mail account config could be rewritten, and `accounts/{id}/aliases` creation had the same gap (#1094063, #1129996). Enumerate every `{id}` route under settings, integrations and account-linking, not only content objects.
- **Short, guessable or leaked ids on small features.** An unsubscribe `sid` (Mars #2354888), sequential draft-image ids on a blog (LINE #1290170), private list ids that are Snowflakes and can be brute-forced (X #885539) and sequential ObjectIds on livechat (Rocket.Chat #3687142) all opened other users' objects. Check what each "minor" id looks like before assuming it is random.
- **The token is bound to a parent, the id is not.** A Rocket.Chat livechat token carried `rc_rid` (a room), but the file endpoint never compared it to the requested file's own room, so any visitor token read any file (#3687142). When a request has both a token/room and an object id, swap only the object id.
- **Alternate lookups and settings that accept a foreign id.** Instacart delivery chat logs by `order_delivery_id` (#144000), a Timeline API returning a private post by id (Automattic #2258950), a tax override taking another shop's collection id (Shopify #93004) and a `vote_id` cast on a friends-only poll (TikTok #1793940) all skipped the owner check the main view had. Look for sibling APIs and "apply this setting to id X" forms.
- **Triage notes.** Needing two UUIDs got rated CVSS Low "high complexity" (SingleStore #3353035). Cancelling a reservation by id was closed as a known duplicate even though the ids were in shared URLs (Yelp #2944357). Showing that the ids sit in the victim's public page source turned an "informative" featured-photo delete into a valid report (LinkedIn #1608735). Vertical bugs inside one tenant pay: a no-permission staff member called an undocumented mutation (Shopify `emailSenderConfigurationUpdate` #980511, $1500).
