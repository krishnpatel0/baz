---
name: graphql_security
description: GraphQL testing — introspection and schema recovery without it (clairvoyance), field- and object-level authorization, batching and alias abuse, injection through arguments
---

# GraphQL Security

> GraphQL gives attackers a query language. The endpoint is one URL; the attack
> surface is the entire schema. The work is introspection → authorization matrix
> → batching/depth abuse → injection via variables.

This is the workflow and proof skill. Federation (`_entities`, `_service`),
subscriptions, `@defer`/`@stream`, Relay cursors, OneOf inputs, persisted
queries, multipart uploads and WAF query reshaping are in `protocols/graphql`.

## Recon

```bash
# endpoint discovery
ffuf -w /opt/wordlists/discovery/graphql.txt -u https://target/FUZZ -mc 200,400
# common paths: /graphql, /graphiql, /api/graphql, /graphql/v1, /v1/graphql,
#               /api/graph, /altair, /playground
```

**Introspection first** — the full schema is the endpoint map:

```graphql
{ __schema { types { name fields { name type { name kind } } } } }
```

If introspection is blocked (many programs do), recover the schema anyway:

| Technique | How |
|---|---|
| field suggestion oracle | misspell a field: `"Did you mean 'orders'?"` leaks the schema one suggestion at a time |
| GET-based introspection | `?query={__schema{...}}` when POST is blocked |
| Apollo tracing / playground artifacts | `/graphql` with `Accept: application/json` + `X-Apollo-Tracing: 1` |
| client-side persisted queries | extract from shipped JS bundles |

`clairvoyance` automates the suggestion-oracle recovery.

## Authorization testing

GraphQL authorization failures are field-level, not endpoint-level — the matrix
from `api_authz_matrices.md` applies per *field*.

| Vector | Test |
|---|---|
| object-level (BOLA) | `user(id: <other-id>) { email }` as role B |
| field-level | role B queries `me { passwordHash }` — filtered or served? |
| mutation-level | `deleteUser(id:)` as role B |
| depth bypass | `user { orders { user { orders { ... } } } }` — object checks on the first hop only |
| alias batching | `query { a: user(id:1){email} b: user(id:2){email} }` — N queries in one |
| array batching | JSON body is an array of queries — authz/rate-limit sees one |
| directive abuse | `@skip`/`@include` to vary queries under a broken parser |
| error-based | partial failures leak data before the error aborts the response |

**Aliases are the GraphQL equivalent of parameter pollution.** Rate limiting and
audit logging that count *requests* miss them.

## Injection via variables

GraphQL variables are typed; type confusion is a real injection class:

| Type confusion | Payload |
|---|---|
| array where scalar expected | `"id": ["1"]` — some ORMs build `IN (…)` clauses |
| object injection | `"filter": {"$ne": null}` — NoSQL operators straight through |
| nested JSON | `"q": {"$regex": ".*"}` |
| string to enum | `"role": "ADMIN "` (trailing space) — enum coercion bugs |

Test variables against the backing store, not the GraphQL layer: a Postgres
backend, a Mongo backend and a Dynamo backend fail differently.

## Denial of service (only where the program allows)

| Vector | Shape |
|---|---|
| deep query | 1000-level nesting |
| circular fragment | `query Q { ...Q }` fragments |
| huge alias count | thousands of aliases in one query |
| introspection depth | massive `__schema` query |

Most programs class GraphQL DoS as out of scope; demonstrate once with a
depth-limited probe and describe. Never loop it.

## Batching and rate-limit evasion

```json
[
  {"query":"mutation { login(u:\"a\",p:\"b\") { token } }"},
  {"query":"mutation { login(u:\"a\",p:\"c\") { token } }"}
]
```

Hundreds of login attempts inside one HTTP request. If the app has rate limiting
on the endpoint and not on operations, this is a credential-stuffing primitive —
and a finding about the rate limiter, not just GraphQL.

## Proof standard

| Claim | Evidence |
|---|---|
| BOLA | role B response containing another user's object fields, the query shown |
| field-level leak | `passwordHash`/`email` in role B's response |
| alias abuse | one request, N operations performed |
| introspection | the recovered schema saved as an artifact |
| batching | request JSON array + N side effects observed |

Save the **introspected schema** as `/workspace/pocs/schema.json` (kept in the
data volume) and the exact queries used. A GraphQL finding without its queries is not
reproducible.

## Tooling

```bash
# schema recovery and testing
clairvoyance https://target/graphql -o /workspace/pocs/schema.json -H "Authorization: Bearer <A>"
#   -w <wordlist> to seed field names (words from the JS bundle work best), -p slow on rate-limited targets
# query testing: build queries from the recovered schema with jq/python and send them with curl
```

Alias batching in Python (one request, N operations — the OTP/login
rate-limit test):

```python
import json, requests
ops = " ".join(f'a{i}: verifyOtp(code:"{i:06d}"){{ok}}' for i in range(100))
r = requests.post("https://target/graphql", json={"query": f"mutation {{ {ops} }}"},
                  headers={"Authorization": "Bearer <A>"}, timeout=30)
print(r.status_code, [k for k, v in (r.json().get("data") or {}).items() if v and v.get("ok")])
```

Keep it bounded (one batch of 100 including your real code) and on your own
account.

## Anti-patterns

- "Introspection disabled" ⇒ "GraphQL secure" (field suggestions leak it anyway)
- Testing only the endpoint, not the schema's mutations
- Ignoring variables because the query "looks safe"
- Deep-query DoS as a headline finding — it is usually out of scope

## Probe → signal (quick)

| Probe | Vulnerable signal |
|---|---|
| Introspection `{__schema{types{name fields{name}}}}` | full schema (also try over GET, with `Content-Type: application/x-www-form-urlencoded`, and over WebSocket) |
| Introspection disabled → field suggestions (`{usr}` → "Did you mean user?") | schema recoverable (Clairvoyance) |
| Object access: `user(id:"<B>"){email}`, `node(id:"<base64 B>")` as A | IDOR (`idor`) |
| Nested resolvers: `me{org{members{email phone}}}` / `invoice{customer{paymentMethods}}` | data through an unchecked edge |
| Mutations as a lower role | function-level authz gap (`broken_function_level_authorization`) |
| Aliases/batching: 100 aliased `login`/`verifyOtp` in one request, or `[{...},{...}]` array batching | rate limit bypass |
| Injection in arguments (`filter`, `where`, `orderBy`, `search`) | SQL/NoSQL/ORM injection (`orm_leak` — Mozilla #3782701 RCE via a filter argument) |
| CSRF: mutation over GET or form content type | forgeable mutations |
| Debug: `extensions.tracing`, stack traces in `errors` | internals leaked |

## Real-world patterns

`search_disclosed_reports(query="graphql <issue>")`:

- HackerOne #489146 — confidential user data via GraphQL; #792927 — any user's email via a GraphQL type; #707433 — `payment_transactions` disclosure.
- Shopify #2207248 — IDOR on billing GraphQL queries ($5,000).
- Mozilla #3782701 — unauthenticated RCE via a GraphQL filter argument ($12,000).
- EXNESS #1864188 — SSRF in a GraphQL query ($3,000).
- X #885539 — private list members disclosed via GraphQL.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_disclosed_reports` for the full write-ups):

- **Filter arguments as code.** Free-form JSON filters handed to query libraries with `$where` support — unauthenticated RCE.
- **Mutations via GET.** CSRF protection only on POST.
- **Invitation and collaborator types.** Fields that return other users' emails and invitation tokens.
- **Throttling only on REST.** Login/token mutations without the REST endpoint's rate limit.
- **URL arguments.** `source`, `url`, `callback` arguments fetched server-side (SSRF).

## Triage reality

- Introspection enabled alone is informative on most programs; field suggestions alone too.
- Paid: what the schema lets you reach — IDOR, auth bypass, injection, rate-limit bypass on OTP/login.


## Tells from disclosed reports
- **Type objects disclose private fields to anyone:** HackerOne's Team and SurveyRatingItem leaked `private_comment`, `report_sources`, `vpn_suspended` and counts ($2.5k each). `gid://` node lookups gave $25k. Query `node(id:)` with other types' gids and ask for every field.
- **Undocumented mutations:** Shopify `fileCopy` across stores ($2k), `AdminGenerateSessionPayload` leaked to staff without permission. Harvest names from JS bundles and field suggestions.
- **Arguments passed to backends:** `filter` into sift `$where` (RCE $12k), `sort_query` into Elasticsearch painless ($7k), `source` URLs (SSRF, EXNESS $3k).
- **GraphQL via GET** allows CSRF on mutations (GitLab $3.37k).
- **Mutation responses leak** (SaveCollaborators returned invitee emails, $12.5k).
- **Aliasing and batching** bypass per-request rate limits on OTP or phone verification.
- **Enumerable ids in `node()`.** Unauthenticated `node(id:"gid://hackerone/PolicyPageAssetGroupsIndex::PolicyPageAssetGroup/<a>-<b>")` with an inline fragment returned private program assets (#1618347, $25k). Guess gid class names from errors and try each type without auth.
- **Null vs value is an existence oracle.** `team(handle:)` returned `industry` for private handles and null for missing ones (HackerOne #707406, $500).
- **Select extra fields on mutation payloads.** `ShareReportViaEmail` returned `report{impact title vulnerability_information}` and bypassed the redaction the REST view applied (#2357012). Ask for the full object on every mutation result.
- **Internal admin endpoints.** `adminGenerateSession` at `/admin/internal/web/graphql/core` worked for staff without the permission (Shopify #898528). Try `/admin/internal/...` and `/internal/graphql` routes.
- **Alias abuse is DoS, and policies tighten.** Aliasing `verifyAccountRecoveryPhoneNumber` (8s each) caused DoS and was handled under stricter DoS rules (#3287208). Circular introspection (`__schema{types{fields{type{fields...}}}}`) returned 3.7MB (Sorare #2048725); keep it small and only where allowed.
