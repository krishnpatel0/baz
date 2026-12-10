---
name: information-disclosure
description: Information disclosure testing covering error messages, debug endpoints, metadata leakage, and source exposure
---

# Information Disclosure

Information leaks accelerate exploitation by revealing code, configuration, identifiers, and trust boundaries. Treat every response byte, artifact, and header as potential intelligence. Minimize, normalize, and scope disclosure across all channels.

## Attack Surface

- Errors and exception pages: stack traces, file paths, SQL, framework versions
- Debug/dev tooling reachable in prod: debuggers, profilers, feature flags
- DVCS/build artifacts and temp/backup files: .git, .svn, .hg, .bak, .swp, archives
- Configuration and secrets: .env, phpinfo, appsettings.json, Docker/K8s manifests
- API schemas and introspection: OpenAPI/Swagger, GraphQL introspection, gRPC reflection
- Client bundles and source maps: webpack/Vite maps, embedded env, `__NEXT_DATA__`, static JSON
- Headers and response metadata: Server/X-Powered-By, tracing, ETag, Accept-Ranges, Server-Timing
- Storage/export surfaces: public buckets, signed URLs, export/download endpoints
- Observability/admin: /metrics, /actuator, /health, tracing UIs (Jaeger, Zipkin), Kibana, Admin UIs
- Directory listings and indexing: autoindex, sitemap/robots revealing hidden routes

## High-Value Surfaces

### Errors and Exceptions

- SQL/ORM errors: reveal table/column names, DBMS, query fragments
- Stack traces: absolute paths, class/method names, framework versions, developer emails
- Template engine probes: `{{7*7}}`, `${7*7}` identify templating stack
- JSON/XML parsers: type mismatches leak internal model names

### Debug and Env Modes

- Debug pages: Django DEBUG, Laravel Telescope, Rails error pages, Flask/Werkzeug debugger, ASP.NET customErrors Off
- Profiler endpoints: `/debug/pprof`, `/actuator`, `/_profiler`, custom `/debug` APIs
- Feature/config toggles exposed in JS or headers

### DVCS and Backups

- DVCS: `/.git/` (HEAD, config, index, objects), `.svn/entries`, `.hg/store` → reconstruct source and secrets
- Backups/temp: `.bak`/`.old`/`~`/`.swp`/`.swo`/`.tmp`/`.orig`, db dumps, zipped deployments
- Build artifacts: dist artifacts containing `.map`, env prints, internal URLs

### Configs and Secrets

- Classic: web.config, appsettings.json, settings.py, config.php, phpinfo.php
- Containers/cloud: Dockerfile, docker-compose.yml, Kubernetes manifests, service account tokens
- Credentials and connection strings; internal hosts and ports; JWT secrets

### API Schemas and Introspection

- OpenAPI/Swagger: `/swagger`, `/api-docs`, `/openapi.json` — enumerate hidden/privileged operations
- GraphQL: introspection enabled; field suggestions; error disclosure via invalid fields
- gRPC: server reflection exposing services/messages

### Client Bundles and Maps

- Source maps (`.map`) reveal original sources, comments, and internal logic
- Client env leakage: `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` variables; embedded secrets
- `__NEXT_DATA__` and pre-fetched JSON can include internal IDs, flags, or PII

### Headers and Response Metadata

- Fingerprinting: Server, X-Powered-By, X-AspNet-Version
- Tracing: X-Request-Id, traceparent, Server-Timing, debug headers
- Caching oracles: ETag/If-None-Match, Last-Modified/If-Modified-Since, Accept-Ranges/Range

### Storage and Exports

- Public object storage: S3/GCS/Azure blobs with world-readable ACLs or guessable keys
- Signed URLs: long-lived, weakly scoped, re-usable across tenants
- Export/report endpoints returning foreign data sets or unfiltered fields

### Observability and Admin

- Metrics: Prometheus `/metrics` exposing internal hostnames, process args
- Health/config: `/actuator/health`, `/actuator/env`, Spring Boot info endpoints
- Tracing UIs: Jaeger/Zipkin/Kibana/Grafana exposed without auth

### Cross-Origin Signals

- Referrer leakage: missing/weak referrer policy leading to path/query/token leaks to third parties
- CORS: overly permissive Access-Control-Allow-Origin/Expose-Headers revealing data cross-origin; preflight error shapes

### File Metadata

- EXIF, PDF/Office properties: authors, paths, software versions, timestamps, embedded objects

### Cloud Storage

- S3/GCS/Azure: anonymous listing disabled but object reads allowed; metadata headers leak owner/project identifiers
- Pre-signed URLs: audience not bound; observe key scope and lifetime in URL params

## Key Vulnerabilities

### Differential Oracles

- Compare owner vs non-owner vs anonymous for the same resource
- Track: status, length, ETag, Last-Modified, Cache-Control
- HEAD vs GET: header-only differences can confirm existence
- Conditional requests: 304 vs 200 behaviors leak existence/state

### CDN and Cache Keys

- Identity-agnostic caches: CDN/proxy keys missing Authorization/tenant headers
- Vary misconfiguration: user-agent/language vary without auth vary leaks content
- 206 partial content + stale caches leak object fragments

### Cross-Channel Mirroring

- Inconsistent hardening between REST, GraphQL, WebSocket, and gRPC
- SSR vs CSR: server-rendered pages omit fields while JSON API includes them

## Triage Rubric

- **Critical**: Direct disclosure of secrets that provide broad privileged control, with successful use validated where safe
- **High**: Direct disclosure of highly sensitive data, cross-tenant data, or credentials with serious demonstrated access
- **Medium**: Unauthorized access to a limited set of genuinely restricted data, or a fully validated chain from the disclosure to a concrete security consequence
- **Low**: Limited unauthorized disclosure with modest sensitivity and no serious direct consequence
- **Informational / no report**: Public or intended client data, generic headers, internal names or private addresses, versions without a reachable exploit, and source maps or diagnostics that expose no secrets or restricted source

Do not assign Confidentiality Low merely because information helps reconnaissance. CVSS C:L requires actual access to restricted information. If a path, hostname, version, source map, schema, or debug value only suggests a possible second vulnerability, either validate that complete chain and score its demonstrated outcome or leave C:N and omit the vulnerability report.

## Exploitation Chains

### Credential Extraction
- DVCS/config dumps exposing secrets (DB, SMTP, JWT, cloud)
- Keys → cloud control plane access

### Version to CVE
1. Derive precise component versions from headers/errors/bundles
2. Map to known CVEs and confirm reachability
3. Execute minimal proof targeting disclosed component

### Path Disclosure to LFI
1. Paths from stack traces/templates reveal filesystem layout
2. Use LFI/traversal to fetch config/keys

### Schema to Auth Bypass
1. Schema reveals hidden fields/endpoints
2. Attempt requests with those fields; confirm missing authorization

## Testing Methodology

1. **Build channel map** - Web, API, GraphQL, WebSocket, gRPC, mobile, background jobs, exports, CDN
2. **Establish diff harness** - Compare owner vs non-owner vs anonymous; normalize on status/body length/ETag/headers
3. **Trigger controlled failures** - Malformed types, boundary values, missing params, alternate content-types
4. **Enumerate artifacts** - DVCS folders, backups, config endpoints, source maps, client bundles, API docs
5. **Correlate to impact** - Versions→CVE, paths→LFI/RCE, keys→cloud access, schemas→auth bypass


## False Positives

- Intentional public docs or non-sensitive metadata with no exploit path
- Generic errors with no actionable details
- Redacted fields that do not change differential oracles
- Version banners with no exposed vulnerable surface and no chain
- Owner-visible-only details that do not cross identity/tenant boundaries


## Pro Tips

1. Start with artifacts (DVCS, backups, maps) before payloads; artifacts yield the fastest wins
2. Normalize responses and diff by digest to reduce noise when comparing roles
3. Hunt source maps and client data JSON; they often carry internal IDs and flags
4. Probe caches/CDNs for identity-unaware keys; verify Vary includes Authorization/tenant
5. Treat introspection and reflection as configuration findings across GraphQL/gRPC
6. Mine observability endpoints last; they are noisy but high-yield in misconfigured setups
7. Chain quickly to a concrete risk and stop—proof should be minimal and reversible

## Probe → signal

| Probe | Vulnerable signal |
|---|---|
| API responses vs UI: diff JSON fields against what the page shows | extra fields (email, phone, internal ids, tokens, `is_admin`, hashes) returned to other users |
| Other users' profiles/objects via public endpoints, GraphQL types, search/autocomplete | PII of users who never made it public |
| Error triggering: bad types, missing params, invalid JSON, very long input | stack traces with secrets, SQL, internal hosts (low unless secrets) |
| Debug/ops endpoints: `/actuator/env`, `/debug`, `/_profiler`, `/server-status`, `/metrics`, `/.env`, `/config.json`, `/phpinfo.php`, `/graphql` introspection | config, credentials, internal topology |
| Source/artifact exposure: `/.git/HEAD`, `/.svn/entries`, `/.DS_Store`, `*.map`, `backup.zip`, `*.bak`, `~` files | source code, secrets (`reconnaissance/javascript_analysis`, `secret_validation`) |
| Storage: public buckets/blobs, signed URLs that never expire, directory listings | customer files |
| Caching: authenticated responses cached publicly (`Cache-Control` missing, `cache_poisoning` deception) | another user's data served to you |
| Third parties: tokens/PII in URLs leaking via `Referer`, analytics, logs | token at a third party |

Quick wordlist pass for exposed files:
`ffuf -u https://target/FUZZ -w /opt/wordlists/discovery/quickhits.txt -mc 200,206 -fs <404 size>`
(`backup.txt` for backup names, `spring-boot.txt` for actuator paths).

### Exposed `.git` — prove it, then mine it

```bash
T=https://target.com
curl -s $T/.git/HEAD                       # "ref: refs/heads/main" = real repo, not a soft-404
curl -s $T/.git/config                     # remote URL, sometimes credentials in it
curl -s $T/.git/logs/HEAD | tail -5        # recent commits: author, message
# one object proves source read: take a hash from logs/HEAD
h=<40-hex>; curl -s $T/.git/objects/${h:0:2}/${h:2} | python3 -c "import sys,zlib;print(zlib.decompress(sys.stdin.buffer.read())[:400])"
```

There is no git dumper in the sandbox. When the index is readable, walk it in
Python (`/.git/index` lists every path and blob hash; fetch each blob as above)
into `/workspace/extra/<host>-git/`, then `gitleaks dir` / `trufflehog filesystem`
on it. Report counts and file names; validate any secret per
`reconnaissance/secret_validation`.

### Source maps

`sourcemapper -url https://target.com/static/js/main.abc.js.map -output /workspace/extra/<host>-src`
rebuilds the original tree; grep it for `apiKey`, `secret`, internal hosts and
admin routes (`reconnaissance/javascript_analysis`). A map with no secrets or
restricted logic is informational.

## Real-world patterns

`search_disclosed_reports(query="<data> exposed via <feature>", vuln_class="information_disclosure")`:

- HackerOne #489146 — confidential user data via GraphQL; #2032716 — any hacker's email via a GraphQL mutation ($12,500); #807448 — emails of users invited by username ($7,500).
- GitLab #509924 — model serialization exposing all runner tokens ($12,000); #850447 — workhorse bypass reading allowed-path files ($10,000).
- Starbucks #716292, Snapchat #396467 — API keys and tokens leaked through public repositories.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_disclosed_reports` for the full write-ups):

- **Export features.** "Export as zip/CSV/PDF" and data exports that include removed attachments, hidden comments or partially disclosed content (several $10k+ reports). Always compare the export with the UI.
- **Whole-model serialisation.** Endpoints that return a full model (`to_json`) leak tokens and secrets — runner tokens, API keys — when a feature lets you reference an object you cannot otherwise read.
- **Mutation responses.** GraphQL mutations (invite, add collaborator) that return the invitee's email or token for any username.
- **Caching of personal responses.** `Set-Cookie` or user data on responses marked `Cache-Control: public`.
- **State side effects.** Changing one setting (email, plan) silently resets a privacy setting.
- **Existence oracles.** Counts and error differences that reveal private objects (private programs, reports, repositories).

## Proof standard (Baz)

- The exact field and whose data it is (your second account's, or redacted samples), the request that returns it, and why it's not intended to be visible.
- For secrets: validate per `reconnaissance/secret_validation` and show the identity/privilege, never use it.
- Counts over content: "endpoint returns email+phone for any of ~N users" with one redacted example.
- Every non-None CVSS impact metric needs evidence of restricted data actually exposed; a version, path or hostname alone scores C:N (Triage Rubric above).

## Triage reality

- Informative: versions, stack traces without secrets, internal IPs, `robots.txt`, usernames/emails already public, "verbose headers".
- Paid: PII of other users, credentials/tokens/API keys that work, source code with secrets, other tenants' data.
## Tells from disclosed reports
- **The biggest payouts are credentials:** a GitHub token ($50k), a certificate in a git repo ($40k), Artifactory credentials on GitHub, CI logs (Travis), employees' public repos. Prove scope with one harmless call.
- **Exposed internal services:** Jenkins, Grafana, Zeppelin ($35k), Presto, Kubernetes, Elasticsearch, Memcache, Spring Actuator ($12.5k), Confluence.
- **Over-serialised responses:** JSON returning the whole model, including tokens (GitLab runner tokens, $12k), and invitee emails in mutation responses ($12.5k).
- **Exports and zips** containing internal attachments (HackerOne $12.5k, $10k).
- **Memory leaks from parsers** (librsvg leaking AWS keys, $8.8k). Converters return uninitialised memory.
- **Cross-origin identity leaks:** cookie-dependent JS (`sw.js` user id), error- or timing-based oracles, discoverability bypasses through other clients.
- **Not paid:** versions, stack traces without secrets, internal IPs, generic directory listings.
