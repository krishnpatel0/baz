---
name: broken-function-level-authorization
description: BFLA testing for action-level authorization failures across endpoints, admin functions, and API operations
---

# Broken Function Level Authorization (BFLA)

BFLA is action-level authorization failure: callers invoke functions (endpoints, mutations, admin tools) they are not entitled to. It appears when enforcement differs across transports, gateways, roles, or when services trust client hints. Bind subject × action at the service that performs the action.

## Attack Surface

- Vertical authz: privileged/admin/staff-only actions reachable by basic users
- Feature gates: toggles enforced at edge/UI, not at core services
- Transport drift: REST vs GraphQL vs gRPC vs WebSocket with inconsistent checks
- Gateway trust: backends trust X-User-Id/X-Role injected by proxies/edges
- Background workers/jobs performing actions without re-checking authz

## High-Value Actions

- Role/permission changes, impersonation/sudo, invite/accept into orgs
- Approve/void/refund/credit issuance, price/plan overrides
- Export/report generation, data deletion, account suspension/reactivation
- Feature flag toggles, quota/grant adjustments, license/seat changes
- Security settings: 2FA reset, email/phone verification overrides

## Reconnaissance

### Surface Enumeration

- Admin/staff consoles and APIs, support tools, internal-only endpoints exposed via gateway
- Hidden buttons and disabled UI paths (feature-flagged) mapped to still-live endpoints
- GraphQL schemas: mutations and admin-only fields/types; gRPC service descriptors (reflection)
- Mobile clients often reveal extra endpoints/roles in app bundles or network logs

### Signals

- 401/403 on UI but 200 via direct API call; differing status codes across transports
- Actions succeed via background jobs when direct call is denied
- Changing only headers (role/org) alters access without token change

## Key Vulnerabilities

### Verb Drift and Aliases

- Alternate methods: GET performing state change; POST vs PUT vs PATCH differences; X-HTTP-Method-Override/_method
- Alternate endpoints performing the same action with weaker checks (legacy vs v2, mobile vs web)

### Edge vs Core Mismatch

- Edge blocks an action but core service RPC accepts it directly; call internal service via exposed API route or SSRF
- Gateway-injected identity headers override token claims; supply conflicting headers to test precedence

### Feature Flag Bypass

- Client-checked feature gates; call backend endpoints directly
- Admin-only mutations exposed but hidden in UI; invoke via GraphQL or gRPC tools

### Batch Job Paths

- Create export/import jobs where creation is allowed but finalize/approve lacks authz; finalize others' jobs
- Replay webhooks/background tasks endpoints that perform privileged actions without verifying caller

### Content-Type Paths

- JSON vs form vs multipart handlers using different middleware: send the action via the most permissive parser

## Advanced Techniques

### GraphQL

- Resolver-level checks per mutation/field; do not assume top-level auth covers nested mutations or admin fields
- Abuse aliases/batching to sneak privileged fields; persisted queries sometimes bypass auth transforms

```graphql
mutation Promote($id:ID!){
  a: updateUser(id:$id, role: ADMIN){ id role }
}
```

### gRPC

- Method-level auth via interceptors must enforce audience/roles; probe direct gRPC with tokens of lower role
- Reflection lists services/methods; call admin methods that the gateway hid

### WebSocket

- Handshake-only auth: ensure per-message authorization on privileged events (e.g., admin:impersonate)
- Try emitting privileged actions after joining standard channels

### Multi-Tenant

- Actions requiring tenant admin enforced only by header/subdomain; attempt cross-tenant admin actions by switching selectors with same token

### Microservices

- Internal RPCs trust upstream checks; reach them through exposed endpoints or SSRF; verify each service re-enforces authz

## Bypass Techniques

### Header Trust

- Supply X-User-Id/X-Role/X-Organization headers; remove or contradict token claims; observe which source wins

### Route Shadowing

- Legacy/alternate routes (e.g., /admin/v1 vs /v2/admin) that skip new middleware chains

### Idempotency and Retries

- Retry or replay finalize/approve endpoints that apply state without checking actor on each call

### Cache Key Confusion

- Cached authorization decisions at edge leading to cross-user reuse; test with Vary and session swaps

## Testing Methodology

1. **Build Actor × Action matrix** - Unauth, basic, premium, staff/admin; enumerate actions per role
2. **Obtain tokens/sessions** - For each role
3. **Exercise every action** - Across all transports and encodings (JSON, form, multipart), including method overrides
4. **Vary headers and selectors** - Org/tenant/project; test behind gateway vs direct-to-service
5. **Include background flows** - Job creation/finalization, webhooks, queues; confirm re-validation


## False Positives

- Read-only endpoints mislabeled as admin but publicly documented
- Feature toggles intentionally open to all roles for preview/beta with clear policy
- Simulated environments where admin endpoints are stubbed with no side effects


## Pro Tips

1. Start from the role matrix; test every action with basic vs admin tokens across REST/GraphQL/gRPC
2. Diff middleware stacks between routes; weak chains often exist on legacy or alternate encodings
3. Inspect gateways for identity header injection; never trust client-provided identity
4. Treat jobs/webhooks as first-class: finalize/approve must re-check the actor
5. Prefer minimal PoCs: one request that flips a privileged field or invokes an admin method with a basic token

## Probe → signal

Build the role matrix: every role you can obtain (anonymous, user, read-only,
member, admin of org A) × every function (admin endpoints, management APIs,
exports, invites, billing). Capture each function as the highest role, replay as
each lower role with `repeat_request`.

| Probe | Vulnerable signal |
|---|---|
| Admin API (`/api/admin/*`, `/internal/*`, `/manage/*`, GraphQL mutations only admins see) as a normal user | 2xx with real effect (re-read to confirm) |
| Same with **no** session | works unauthenticated |
| Read-only / viewer role performing writes (invite, delete, publish, change settings) | write succeeds |
| API key / OAuth app with limited scope calling out-of-scope endpoints | scope not enforced (X #1032468: read-only app could publish/delete) |
| Hidden UI functions (disabled buttons, feature flags) called directly | function works |
| Method swap on the same route (GET allowed, POST/PUT/DELETE not checked) | write allowed |
| Version/legacy routes, mobile API host | missing role checks |
| Path tricks on protected routes (`/admin;/`, `/ADMIN`, `/admin/.`) | gateway rule bypassed (`proxy_path_confusion`) |

`api_authz_matrices` has the matrix workflow; `graphql_security` for per-field checks.

## Real-world patterns

`search_disclosed_reports(query="<role> can <action>", vuln_class="access_control")`:

- GitLab #446585 — exfiltrate/mutate repository data through an injected templated service ($11,000); #689314 — project templates copying private data ($12,000).
- HackerOne #792927 — any user's email queryable on a GraphQL type.
- Shopify #910300 — email confirmation bypass leading to privilege escalation.
- X #1032468 — read-only application able to publish/delete.

## Proof standard (Baz)

- Two roles you own. The function performed as the high role (baseline) and the identical request as the low role, plus a re-read proving the effect.
- Note where enforcement differs (REST vs GraphQL, web vs mobile API, JSON vs form) and that the UI hid the action the backend accepted.

## Triage reality

- Rejected: endpoints that return 200 with an error body, "admin page loads but every action 403s", reading data the low role can already see elsewhere.
- Paid: privileged writes, admin data reads, cross-org management, unauthenticated admin functions.

## Tells from disclosed reports

Frequency: access control is the biggest class in the corpus, and the bulk of paid reports are one of the shapes below. Staff-permission bugs on Shopify alone fill dozens of reports.

### Where the missing check hides
- **Second route to the same function.** The guarded UI path checks, the sibling does not: bulk endpoints (`reply_action=agree-on-going-public` skipping moderator approval, H1 #452959 $2.5k), clone/duplicate/copy (Nextcloud board-create restriction #2388183, Dust agent clone #3114554), slash commands (`POST /api/v4/commands/execute` with another `channel_id` posts to a read-only channel, Mattermost #151459, #1851818; Hubs /commands #1987011), import/export, "Move to" (GitLab Reporter uploads designs, #1112297 $600), print/export views (drchrono `examroom_printer_friendly/<office>/<dates>` #59508), and the "invite/transfer" flows.
- **Different GraphQL entry point, different enforcement.** `appCreditCreate` denied on the internal endpoint but accepted through the GraphiQL/app-proxy entry (Shopify #1257428); undocumented mutations with no UI (`fileCopy` cross-store #981472 $2k, `createPentestOpportunity` #2040756, `billingChargesExport` #1010835 $1.9k, `staffOrderNotificationSubscriptionCreate/Delete` #1102652). Pull the full mutation list from introspection or the JS bundle and replay each as a staff account with zero permissions.
- **GraphQL `node(id:)`/`object_from_id` accepts any GID type.** A Maintainer deleted a repository through the snippet-destroy mutation by passing a project GID (GitLab #858671 $4k); the `node` interface skipped the per-type protector for Pentesters (H1 #781150). Swap the GID type, not just the number.
- **Legacy and deprecated API versions.** `owners.query` skipped the view policy (Phabricator #1584409), old Rocket.Chat/Meteor methods callable over DDP (`addSamlProvider` unauthenticated, #1049375; `starMessage` with a foreign rid, #1060837), Valve partner `ajaxpackagesave`/`ajaxpackagemerge`/`assignkeys` families (#815547, #972243, $20k #391217). When one endpoint of a family is fixed, test its siblings by name.
- **Handler files named for the owner area.** `/php/restaurant_menus_handler.php`, `dashboard_handler.php` (Zomato #300454, #300099), `/users/create_admin` with a plain cookie (Stocky #1245736), `/admins` API creating internal role types (LINE #836081), `/policy_scopes` appended to a program path (H1 #1868473). Guess sibling admin paths from the ones you can see.
- **Next.js/SPA data routes.** `/_next/data/<buildId>/internal/...json` skipped the path-prefix auth redirect for `/internal` (Shopify #3954327 $3.1k). The same applies to any framework that serves page data from a second URL.
- **Exposed management surface.** Spring actuator through a gateway (Semrush #1022048), unauth `PUT /api/application/state` (PlayStation #993722 $1k), Sidekiq/Eureka/Argo/Jenkins `/script`, debug panels (LINE Game #986679), `/server-status`, cron endpoints (WHO `/internal/cron/refreshCaseStats`). Cheap to probe on every host.
- **Self-registration on admin portals.** Hidden admin sign-up endpoints let anyone create a sysadmin (MTN #2801787, DoD #2190808, Essity supplier portal #4071064); default creds on admin panels still pay on VDP programs.

### Permission model gaps (read the permission docs, then break each row)
- **Staff with no or unrelated permissions.** Shopify paid for: Settings-only editing order webhooks (#431633, $500), Customers-only reading full orders (#1392032 $800), Apps-only "Get invite link" resetting an activated customer (#1266828 $1.6k), no-perm staff listing billing promotions (#1044869 $600), activity feed over GraphQL (#528940), creating flows without Apps perm (#1521336), editing packing-slip templates (#417839). Method: create a staff user with one tick, replay the owner's HAR with the staff cookie.
- **Permission AND implemented as OR.** Custom apps created/edited/installed with a subset of the required permissions (Shopify #1555502 $1.9k); an editor creating dev stores via a `dev_store` token (#1167453); `permissionRequired` typo leaving `/api/apps/logs` open (Rocket.Chat #3589551).
- **Scoped tokens do not map to permissions.** A PAT with only Pull Request scope read issue comments (GitHub #2184950) and one with read-only Issues edited comments through contents write (#2209433); a PAT without repo scope read private issues through search (#3522254); app user-to-server tokens reached org ProjectV2 and org-owner functions (GitHub #1711938, #1732595). Search, export, and GraphQL are the usual unscoped read paths.
- **Token edits its own scope.** A scoped app token could PUT its own permissions (Nextcloud #1193321 $1k); a key checked against an `appid` parameter then acted on a hardcoded app (Valve #577584): auth object != acted-on object.
- **Roles that grant a pivot.** Guest adds self to a `bot` group, then a bot-owned integration script runs as admin (Rocket.Chat #501081); admin over the owner (Streamlabs owner token #1174527, Shopify admin edits owner-only login services #56626 $1k); settings-only role points SMTP at an attacker host so reset mails leak (PortSwigger #2279010); Program-permission member reaches `/team/groups` and grants Admin (H1 #605720); inviting the same email twice with different roles creates a hidden admin (Reddit #1596663).
- **Role changes by IDs you do not own.** `PUT /membership/<id>` or `DELETE /api/memberships/<id>` on higher-ranked members (Helium #809816, #810320), inviting on behalf of another admin via `/users/<otherId>/invites` (8x8 #1474536), Shopify Plus ops that take an org id plus a user id and only check the first (`UpdateOrganizationUserRole`, `...TfaEnforcement`, #1084638, #1085042), Cloudflare roll-token on another user's token id (#1525309).
- **Entitlement gates enforced in the UI only.** Paid theme installed/published by id (Shopify #927567, #953083 race), custom-field trial ACL ordered wrong (H1 #634679), iframe/integrations without upgrade (Infogram #594080), minimum bounty preference (H1 #981036), Zomato Gold arbitrary amount (#254211). Flip the feature from a free account via the raw request.

### State, time, and lifecycle
- **Revoked actors keep working.** Removed Shopify staff keep their app access tokens and app-mediated edits (#700831, #416983, bypass #698708, #273099); kicked/banned/deactivated users still use API keys, CI job tokens, GraphQL, or old sessions (H1 #1577940, #2081930, GitLab #497047 $1.5k, #1192460, #1285226, Shopify mobile #175490, 8x8 #1473071, #1479894). Grant, capture a token/session/invite, revoke, then replay everything captured.
- **Permissions checked at create, not use.** Webhooks keep firing after the creator's read permission is removed (#227230); pending invites survive removal of the inviter (Omise #3303136); role downgraded to none keeps old requests valid (Omise #1607756); cloned agents keep access after revoke (Dust #3114554).
- **Transfers and moves leave ghosts.** Subgroup transfer keeps old parent's members invisibly (GitLab #790786); public-to-private repo keeps code in Elasticsearch (#748375); an outside collaborator added during repo transfer (GitHub #2190827).
- **Multi-step verification skipped by going to the last step.** Lark admin-log download OTP bypassed by hitting the download URL (#1948506); client flag flipped false to true unlocks a 2FA-gated invite only when the server fails to recheck (Omise #3356149); `Content-Length: 0` POST to turn a 403 into 200 (DoD #991717).
- **Alternate clients ignore restrictions.** Android app, WebDAV sync client, OIDC bearer path, or zip-the-parent-folder download around "no download" and group restrictions (Nextcloud #2380133, #2247457, #642515, #3572848); GitLab Pages artifact preview ignored the group IP allowlist (#1591412); API keys skip account-state checks at H1 (seen three times).

### Reading as a write-path
- **Search, autocomplete, notifications, export, and project export serialize things the UI hides.** GitLab search leaks private projects/milestones/notes (#692252, #460815, #710006), Nextcloud autocomplete `itemType=call&itemId=<room>` lists room members (#1850407), project export included members' auth tokens (#158330), sorting by a hidden field as oracle (H1 #955286), `/policy_scopes` leaking all scopes.
- **Reaction endpoints accept restricted ids.** Like/vote/star/pin on a private object (X Circle #1694304, Reddit private subreddit `/api/vote` #1298902, Mozilla pin comments #3025797), then read the result through notifications.

### Platform specifics
- **IP allowlists via headers.** `X-Forwarded-For: 127.0.0.1` opened nginx_status, studio admin paths, and internal business APIs (Acronis #1224089, Snapchat #382678, Yelp #1011767). Try `X-Real-IP`, `X-Originating-IP`, `Forwarded` too.
- **Proxy and parser quirks.** More than 100 request headers skipped a WAF ruleset (Cloudflare #3027461), h2c upgrade tunnels bypass proxy filters (Pingora #3622877), `..;/` reached Tomcat scripts (Informatica #1004007), `/hax/..CFIDE/adminapi/` (ColdFusion CVE-2023-38205).
- **Cross-channel tokens.** A token minted for one channel/app accepted by another (LINE #1314162 $2k, Reverb #314808, Basecamp third-party OAuth token minting a web session #3999856); OAuth consent that does not display a scope (GitHub #3713965).

### Triage notes
- Fixed quickly and often downgraded when the effect is cosmetic (names, upvote percentages, unsubscribe, online status); rejected when the "bypass" is only response tampering the server never honours.
