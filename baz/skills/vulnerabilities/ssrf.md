---
name: ssrf
description: SSRF testing for cloud metadata access, internal service discovery, and protocol smuggling
---

# SSRF

Server-Side Request Forgery enables the server to reach networks and services the attacker cannot. Focus on cloud metadata endpoints, service meshes, Kubernetes, and protocol abuse to turn a single fetch into credentials, lateral movement, and sometimes RCE.

## Attack Surface

**Scope**
- Outbound HTTP/HTTPS fetchers (proxies, previewers, importers, webhook testers)
- Non-HTTP protocols via URL handlers (gopher, dict, file, ftp, smb wrappers)
- Service-to-service hops through gateways and sidecars (envoy/nginx)
- Cloud and platform metadata endpoints, instance services, and control planes

**Direct URL Params**
- `url=`, `link=`, `fetch=`, `src=`, `webhook=`, `avatar=`, `image=`

**Indirect Sources**
- Open Graph/link previews, PDF/image renderers
- Server-side analytics (Referer trackers), import/export jobs
- Webhooks/callback verifiers

**Protocol-Translating Services**
- PDF via wkhtmltopdf/Chrome headless, image pipelines
- Document parsers, SSO validators, archive expanders

**Less Obvious**
- GraphQL resolvers that fetch by URL
- Background crawlers, repository/package managers (git, npm, pip)
- Calendar (ICS) fetchers

## High-Value Targets

### AWS

- IMDSv1: `http://169.254.169.254/latest/meta-data/` → `/iam/security-credentials/{role}`, `/user-data`
- IMDSv2: requires token via PUT `/latest/api/token` with header `X-aws-ec2-metadata-token-ttl-seconds`, then include `X-aws-ec2-metadata-token` on subsequent GETs
- If sink cannot set headers or methods, seek intermediaries that can
- ECS/EKS task credentials: `http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`

### GCP

- Endpoint: `http://metadata.google.internal/computeMetadata/v1/`
- Required header: `Metadata-Flavor: Google`
- Target: `/instance/service-accounts/default/token`

### Azure

- Endpoint: `http://169.254.169.254/metadata/instance?api-version=2021-02-01`
- Required header: `Metadata: true`
- MSI OAuth: `/metadata/identity/oauth2/token`

### Kubernetes

- Kubelet: 10250 (authenticated) and 10255 (deprecated read-only)
- Probe `/pods`, `/metrics`, exec/attach endpoints
- API server: `https://kubernetes.default.svc/`
- Authorization often needs service account token; SSRF that propagates headers/cookies may reuse them
- Service discovery: attempt cluster DNS names (`svc.cluster.local`) and default services (kube-dns, metrics-server)

### Internal Services

- Docker API: `http://localhost:2375/v1.24/containers/json` (no TLS variants often internal-only)
- Redis/Memcached: `dict://localhost:11211/stat`, gopher payloads to Redis on 6379
- Elasticsearch/OpenSearch: `http://localhost:9200/_cat/indices`
- Message brokers/admin UIs: RabbitMQ, Kafka REST, Celery/Flower, Jenkins crumb APIs
- FastCGI/PHP-FPM: `gopher://localhost:9000/` (craft records for file write/exec when app routes to FPM)

## Key Vulnerabilities

### Protocol Exploitation

**Gopher**
- Speak raw text protocols (Redis/SMTP/IMAP/HTTP/FCGI)
- Use to craft multi-line payloads, schedule cron via Redis, or build FastCGI requests

**File and Wrappers**
- `file:///etc/passwd`, `file:///proc/self/environ` when libraries allow file handlers
- `jar:`, `netdoc:`, `smb://` and language-specific wrappers (`php://`, `expect://`) where enabled

### Address Variants

- Loopback: `127.0.0.1`, `127.1`, `2130706433`, `0x7f000001`, `::1`, `[::ffff:127.0.0.1]`
- RFC1918/link-local: 10/8, 172.16/12, 192.168/16, 169.254/16
- Test IPv6-mapped and mixed-notation forms

### URL Confusion

- Userinfo and fragments: `http://internal@attacker/` or `http://attacker#@internal/`
- Scheme-less/relative forms the server might complete internally: `//169.254.169.254/`
- Trailing dots and mixed case: `internal.` vs `INTERNAL`, Unicode dot lookalikes

### Redirect Abuse

- Allowlist only applied pre-redirect: 302 from attacker → internal host
- Test multi-hop and protocol switches (http→file/gopher via custom clients)

### Header and Method Control

- Some sinks reflect or allow CRLF-injection into the request line/headers
- If arbitrary headers/methods are possible, IMDSv2, GCP, and Azure become reachable

## Bypass Techniques

**Address Encoding**
- Decimal, hex, octal representations of IP addresses
- IPv6 variants, IPv4-mapped IPv6, mixed notation

**DNS Rebinding**
- First resolution returns allowed IP, second returns internal target
- Use short TTL DNS records under attacker control

**URL Parser Differentials**
- Different parsing between allowlist checker and actual fetcher
- Exploit inconsistencies in scheme, host, port, path handling

**Redirect Chains**
- Initial URL passes allowlist, redirect targets internal host
- Protocol downgrade/upgrade through redirects

## Blind SSRF

- Use OAST (DNS/HTTP) to confirm egress. `interactsh-client -v` (running
  in the sandbox) gives you a unique `*.oast.fun` domain; embed it in
  the URL parameter and watch the interactsh stdout for the inbound
  DNS/HTTP hit. Each invocation yields a fresh domain — restart between
  payloads if you need to correlate hits to a specific request.
- Derive internal reachability from timing, response size, TLS errors, and ETag differences
- Build a port map by binary searching timeouts (short connect/read timeouts yield cleaner diffs)

## Chaining Attacks

- SSRF → Metadata creds → cloud API access (list buckets, read secrets)
- SSRF → Redis/FCGI/Docker → file write/command execution → shell
- SSRF → Kubelet/API → pod list/logs → token/secret discovery → lateral movement

## Testing Methodology

1. **Identify surfaces** - Every user-influenced URL/host/path across web/mobile/API and background jobs
2. **Establish oracle** - Quiet OAST DNS/HTTP callbacks first
3. **Internal addressing** - Pivot to loopback, RFC1918, link-local, IPv6, hostnames
4. **Protocol variations** - Test gopher, file, dict where supported
5. **Parser differentials** - Test across frameworks, CDNs, and language libraries
6. **Redirect behavior** - Single-hop, multi-hop, protocol switches
7. **Header/method control** - Can you influence request headers or HTTP method?
8. **High-value targets** - Metadata, kubelet, Redis, FastCGI, Docker, Vault, internal admin panels

## False Positives

- Client-side fetches only (no server request)
- Strict allowlists with DNS pinning and no redirect following
- SSRF simulators/mocks returning canned responses without real egress
- Blocked egress confirmed by uniform errors across all targets and protocols
- OAST callbacks where the source IP matches the tester's machine, not the server — the browser or a client-side fetch made the request, not the backend

## Pro Tips

1. Prefer OAST callbacks first; then iterate on internal addressing and protocols
2. Test IPv6 and mixed-notation addresses; filters often ignore them
3. Observe library/client differences (curl, Java HttpClient, Node, Go); behavior changes across services and jobs
4. Redirects are leverage: control both the initial allowlisted host and the next hop
5. Metadata endpoints require headers/methods; verify if your sink can set them or if intermediaries add them
6. Use tiny payloads and tight timeouts to map ports with minimal noise
7. When responses are masked, diff length/ETag/status and TLS error classes to infer reachability
8. Chain quickly to durable impact (short-lived tokens, harmless internal reads) and stop there

## Probe → signal

Every URL-ish input: webhooks, avatar/import-from-URL, PDF/screenshot
generators, link previews, OAuth/OIDC discovery URLs, XML/SVG fetchers, file
converters, "test connection" buttons, headers (`X-Forwarded-Host`, `Referer`)
consumed by back ends.

| Probe | Vulnerable signal |
|---|---|
| `http://<id>.oast.<host>/` from `interactsh-client` | DNS and/or HTTP hit from the target's IP space — server-side fetch confirmed (blind SSRF) |
| Same with `https://` and an unusual port (`:8443`) | egress rules / protocol support mapped |
| `http://127.0.0.1:<port>/`, `http://localhost/` | response differs from a closed-port baseline (body, length, timing) — internal reach |
| `http://169.254.169.254/latest/meta-data/` (AWS; IMDSv1), `http://metadata.google.internal/computeMetadata/v1/` + `Metadata-Flavor: Google` (only if you control headers), Azure `/metadata/instance?api-version=2021-02-01` + `Metadata: true` | metadata content in the response → stop at the role/account name |
| Blocklist bypasses: `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`, `[::1]`, `[::ffff:127.0.0.1]`, `localtest.me`, your domain → 127.0.0.1, `http://a@127.0.0.1`, `http://127.0.0.1#@allowed.com` | filter defeated |
| Redirect: your server `302 → http://169.254.169.254/` | fetcher follows redirects past the allowlist check |
| DNS rebinding (`vulnerabilities/dns_rebinding`) | allowlist checked at resolve time only |
| Scheme switch: `file:///etc/hostname`, `gopher://127.0.0.1:6379/_INFO`, `dict://` | file read or protocol smuggling to internal services |
| Response vs blind | full body echoed vs only status/time — determines impact path |

For blind SSRF, map internal services by timing/status differences on a small
port list (80, 443, 6379, 8080, 9200, 2375, 10250) against one host — not a scan.

## Real-world patterns

`search_disclosed_reports(query="ssrf <feature>", vuln_class="ssrf")`, e.g. `query="pdf"`, `query="webhook"`, `query="import url"`:

- HackerOne #2262382 — SSRF via Analytics Reports ($25,000).
- GitLab #826361 — SSRF on project import via `remote_attachment_url` ($10,000); #632101 — SSRF mitigation bypass; #398799 — unauthenticated blind SSRF in OAuth Jira controller.
- Shopify #341876 — SSRF in Exchange leading to root on all instances.
- Snapchat #530974 — JavaScript-based SSRF exfiltrating Google metadata.
- Reddit #1960765 — blind SSRF to internal services in a Matrix preview API.
- Slack #333419 — TURN server proxying to internal network and metadata.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_disclosed_reports` for the full write-ups):

- **Remote URL fields in imports.** Hidden model fields (`remote_attachment_url`, `import_url`) honoured during import.
- **Link previews and unfurlers.** Chat and social link-preview endpoints fetch arbitrary URLs and return page titles (internal enumeration).
- **Integration and OAuth callbacks.** Integration setup endpoints (issue trackers, chat apps) that fetch user-supplied server URLs, often unauthenticated.
- **Infrastructure features.** Error trackers with source scraping enabled, TURN/STUN media relays proxying to internal ranges, webhooks, GraphQL arguments named `source`/`url`.
- **Resolver quirks.** Hostname handling bugs in runtimes (long names truncated, DNS lookups that disagree with validation).

## Proof standard (Baz)

- Blind: interactsh log entry (unique subdomain per injection point) with the target's source IP and timestamp — `exploitation/blind_oob_exploitation`.
- Internal reach: the internal response (or a clear differential) next to a closed-port baseline.
- Metadata: show the IAM role / service-account **name** only; never fetch or use credentials (`exploitation/post_exploitation`).
- `evidence_steps`: the triggering request with `expect` on the internal marker.
- Say which parts you control (scheme, host, port, path, headers, method) and whether redirects are followed — that decides what is reachable.

## Triage reality

- Low/none: DNS-only pingback from a link-preview bot or email scanner (check the source ASN), SSRF to arbitrary *external* hosts with no internal reach, open "fetch any URL" features documented as such.
- High/critical: internal service response, cloud metadata role, internal admin panels, chaining to RCE (Redis/gopher, Docker API, kubelet).
## Tells from disclosed reports
- **Full-response SSRF pays most:** import-from-URL and "import as docs" (Dropbox via Google Drive $17.5k, Lark $5k), analytics or report generators (HackerOne $25k), file-storage proxies (`/api/file-storage?url=`).
- **URL-shaped model fields set through import:** `remote_attachment_url` (GitLab $10k), `httpUrlToRepo` accepting `file://` ($22k). Look for every field that is later fetched.
- **Third-party features you can reach:** Sentry source-code scraping with a DSN found in the CSP header ($3.5k), TURN servers relaying to internal addresses and metadata (Slack $3.5k), Matrix `preview_url` returning `og:title`.
- **Renderers fetch for you:** PDF generators, Office thumbnails (Slack $4k), FFmpeg HLS, SVG/XXE, wkhtmltopdf.
- **Filter bypasses that worked:** 301 redirect to internal, IP formatting, IPv4-mapped IPv6 (Cloudflare $7.5k), DNS rebinding.
- **Blind SSRF needs a channel back** (title, status, size, timing, image dimensions) to show internal reach, or it's usually closed as low.
- **Cloud metadata is the prize** when reachable (HelloSign AWS keys $4.9k). On serverless (Lambda) the credentials sit in env vars instead.
