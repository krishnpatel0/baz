---
name: api_authz_matrices
description: BOLA/BFLA at scale — building an endpoint x role x object authorization matrix with multiple accounts and testing every cell, instead of one endpoint at a time
---

# API Authorization Matrices — BOLA/BFLA at Scale

> IDOR testing one endpoint at a time is how testers miss the actual finding. An
> authorization matrix — every endpoint × every role — is how you find the one
> endpoint the developers forgot, and *prove* it systematically.

Related: `parameter_pollution` (duplicate and smuggled parameters that reach internal APIs), `webhooks` (IDOR on webhook management, forged incoming events), `session_management` (tokens still valid after logout or role change).

## The model

```
              │ Role A (owner) │ Role B (other tenant) │ Anonymous
GET /orders/1 │      200       │        ???            │    ???
PUT /orders/1 │      200       │        ???            │    ???
GET /users/me │      200       │        200            │    ???
```

The `???` cells are the test. An unexpected 200 in Role B's column is a finding.
An unexpected 200 in Anonymous's column is a critical.

BOLA = object-level (can I read *that object*). BFLA = function-level (can I
*call that operation*). Both come from the same matrix.

## Building the matrix

### 1. Enumerate endpoints

From, in order of value:

- **OpenAPI/Swagger spec** — `/openapi.json`, `/swagger.json`, `/api-docs`,
  `/api/swagger`, plus the dork arsenal's `p-swagger`
- GraphQL introspection — operations and types map 1:1 to endpoints
- JS bundles — `api-calls` extraction from shipped code
- Proxy history — what the app actually calls (Caido sitemap)
- Guessing from the spec of a *previous* API version (`/v1/` vs `/v2/`)

### 2. Enumerate roles

Minimum set for any app with tenancy:

| Role | How obtained |
|---|---|
| Anonymous | no session |
| User A | registration flow |
| User B | second registration (different tenant if multi-tenant) |
| Admin | only if program provides test accounts |

**Never** brute-force or use production accounts. Two self-registered accounts
cover the BOLA surface; admin testing only with program-provided credentials.

### 3. Record object IDs

From User A's traffic: the IDs that appear in paths and bodies (`/orders/8412`,
`"account_id": "acct_9f3"`). These are the objects User B will reach for.

## Running the matrix

For each endpoint × role pair:

```python
# sketch of the sweep the agent should write
for endpoint in endpoints:
    for role in roles:
        r = session[role].request(endpoint.method, endpoint.url,
                                  json=endpoint.body_variant(role))
        matrix[endpoint][role] = (r.status_code, len(r.content), hash(r.text[:200]))
```

Signals, per cell:

| Expected | Actual | Verdict |
|---|---|---|
| 403/404 | 200 + A's data | **BOLA/BFLA** |
| 403/404 | 200 + different record | check what it returned — mass exposure |
| 401 | 200 | auth missing entirely |
| 403 | 403 but body leaks info | response-differential leak |
| 404 | 404 | correct — but compare `404 vs 403` shapes for enumeration |

**Differential details matter**: identical 403s across roles is correct;
*different* 403 bodies (or timing) can leak object existence.

## Body tampering beyond the ID

Authorization bugs hide in fields, not just paths:

| Field | Test |
|---|---|
| `"tenant_id": "t_b"` | swap tenant in the *body* on a path-keyed endpoint |
| `"user_id": 2` | mass-assignment of ownership |
| `"role": "admin"` | privilege escalation via mass assignment |
| `"price": -1`, `"qty": 0` | business logic — see `business_logic.md` |
| `"account": "acct_9f3"` | object reference in nested objects |
| HTTP method | `GET /admin/users` 403 but `HEAD`, `POST` override, or `X-HTTP-Method-Override` passes |

## GraphQL-specific

| Vector | Test |
|---|---|
| field-level authz | query `user { email }` as role B — is `email` still returned? |
| operation-level | mutations blocked at the endpoint but reachable via aliases |
| batching | `[{query1},{query2},...]` — does rate limiting / authz see one request? |
| nested queries | `user { orders { items { price } } }` — depth bypasses object checks |
| introspection as anon | full schema = endpoint map for the matrix |

## REST-specific

| Vector | Test |
|---|---|
| verb tampering | `GET` on a `POST`-guarded route |
| trailing characters | `/admin/users/` vs `/admin/users/.` vs `/admin/users;%2fadmin` |
| case | `/Admin/Users` |
| version drift | `/api/v2/orders` fixed, `/api/v1/orders` not |
| content-type confusion | `Accept: application/json` vs sending XML where both are parsed |
| mass assignment | extra fields in PUT/POST bodies |

## Chained tests

| Chain | Primitives |
|---|---|
| registration enum + matrix | find protected endpoint → confirm role B access → impact |
| IDOR on file IDs → metadata → other-user documents | read chain across object types |
| BOLA read + BOLA write | prove modification, not just viewing |

## Proof standard

| Claim | Minimum evidence |
|---|---|
| BOLA read | role B response containing **User A's object**, with the object id visible in both requests |
| BOLA write | before/after of the object, modified as role B |
| BFLA | role B successfully invoking an admin operation |
| matrix result | the rendered matrix as an artifact |

The matrix itself is evidence — save it as `/workspace/pocs/authz-matrix.md`
(kept in the data volume), every cell filled, the anomalous cells marked.
`idor` has a ready replay script that fills the A / B / anonymous columns from
captured requests. Each "observed ≠ expected" cell needs its own
request/response pair (from `list_requests`) in the report.

## Anti-patterns

- One-endpoint IDOR testing and declaring the API clean
- Using production accounts as role B
- Ignoring 403 body differentials
- Reporting BOLA from a 200 without showing the *other user's* data in it
- Filling the matrix from memory instead of from captured requests

## Real-world patterns

`search_disclosed_reports(query="<role> can <action>", vuln_class="access_control")` and `vuln_class="idor"`:

- Shopify #2207248 — IDOR on billing GraphQL queries ($5,000).
- X #1032468 — read-only OAuth app able to publish/delete.
- GitLab #689314 — project templates copying private data across permission boundaries ($12,000).


## Tells from disclosed reports

- **Test the role columns that exist in the product, not just user A/B.** The paid cells are low-privilege roles inside the same tenant: read-only/viewer, guest, "Settings-only" staff, Analyst, moderator, billing, API-only delegated admin (Shopify staff perms #431633, #1392032, #1044869; LinkedIn Analyst #1572591; Nextcloud API-only delegated admin #3674940; Helium read-only deleting members #810320). Create one account per role in the permission docs and replay the owner's HAR with each.
- **Replay the owner's traffic, not guesses.** Operate the app as owner, export HAR, then run every request with each role's cookie. Hidden-menu pages (`/team/groups`), print views and exports show up as cells that would never be discovered by browsing as the low role.
- **Add a column for "revoked".** Capture a token/session/invite per role, revoke the role (removed staff, banned, deactivated, kicked, downgraded to none), replay (Shopify #700831, GitLab #497047, Omise #1607756, 8x8 #1473071).
- **Add a column for "scoped token".** For PATs/OAuth apps, grant a single scope and replay everything: search, export, GraphQL and neighbouring resources often skip the scope check (GitHub #3522254, #2184950, #2209433; X #1032468).
- **Rows are families.** If `ajaxpackagesave` is broken, try `ajaxpackagemerge`, `assignkeys`, `setcommonredists` (Valve #815547, #972243, #391217, #1018368). If one `UpdateOrganizationUser*` op is IDOR, the rest of that GraphQL file is (Shopify #1084638, #1085042, #1084892, #1084939).
- **Cross-object ids in body or nested args.** `rid` that is checked but a message id in another room is acted on (Rocket.Chat #1060837), key checked against `appid` but action run on a hardcoded app (Valve #577584), tax override or collection id from another shop (#93004 $2k), `original_report_id` of another program (H1 #2516250), `account_id` in Nextcloud Mail alias/update routes (#1094063, #1129996).
- **Same function, other transports.** REST vs GraphQL vs DDP/Meteor methods vs mobile API vs WebDAV vs bulk vs slash-command. GraphQL queries on `node(id)`, search, autocomplete and export often skip per-field checks (GitLab #858671, #692252; H1 #781150).
- **Compare statuses and bodies, not only 200.** UI-redirect 302 whose body still holds the admin page (State #1806387, DoD #736391), 200 with an error body (not a finding), different 403 bodies leaking existence (LinkedIn voyager, H1 #2381253 `terms_acceptance_data.csv` differing).
- **Token vs session parity.** The same action via cookie, API key, bearer, CI job token and GraphQL can differ; API keys skipping ban checks at H1 was seen three times.
