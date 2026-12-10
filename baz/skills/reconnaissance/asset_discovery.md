---
name: asset-discovery
description: Passive asset and attack-surface discovery via certificate transparency, TLS SAN pivoting, passive DNS, and ASN/IP enumeration to find hosts beyond subdomain brute force
---

# Asset Discovery

Most engagements start from a small seed (one domain, one org name) but the real attack surface is far larger: forgotten hosts, staging/internal-named services, acquisitions, and infrastructure that never appears in a wordlist. Build a broad, deduplicated inventory using passive intelligence — certificate transparency, TLS certificate metadata, passive DNS, and ASN/IP data — then collapse it into a probed, classified attack surface. The aim is coverage and pivoting: every certificate, DNS record, and IP is a lead to more assets.

Only use this skill when all subdomains and related assets of the target are in scope — broad discovery pulls in hosts far beyond the seed.

## Full recon checklist

Recon is done when every line below has run for every in-scope apex (or has a stated reason it cannot). Keep files in `/workspace/recon/<domain>/` and never delete them (raw tool output included: testers read them), run long commands in the background with output to a file (`cmd > out.txt 2>&1 &`, then read the file), and stay at the program's rate limits (about 5-10 requests/second per host by default).

On a bug bounty program, filter every host list through the exclusions before probing: `grep -v -F -f /workspace/program/exclusions.txt`.

Keep one layout so every tester finds things without asking:

```
/workspace/recon/<domain>/
  subs/        subfinder.txt crtsh.txt archive.txt brute.txt all.txt
  dns/         resolved.jsonl resolved.txt ips.txt cnames.txt
  live/        httpx.jsonl (status, title, tech, server, cdn, tls) live.txt
  shodan/      internetdb.jsonl hosts/ searches/ summary.md
  ports/       naabu.txt nmap/
  urls/        all.txt (history + crawl, after uro) and the per-class files below
  js/          js_urls.txt (live script URLs), files/ (downloaded scripts),
               endpoints.txt, secrets.txt, sourcemaps/
  crawl/       katana and gospider output
  params/      arjun output
  screens/     gowitness
  leaks/       dork hits, GitHub, buckets (the leak hunter)
  SUMMARY.md   what was found and what looks interesting (below)
```

`/workspace/recon` lives in a Docker volume, not in the container: it survives
the scan and comes back on `--resume`, so check what is already there before
running a checklist line again. The same holds for `/workspace/pocs`,
`/workspace/zeroday` and `/workspace/apps`, and any other file left in
`/workspace` is saved when the scan ends and put back on `--resume`. `/workspace/known/<domain>/` (when present) is
the last complete recon of this target from an earlier scan: start from its
`SUMMARY.md` and lists, then refresh (new subdomains, newly live hosts, new URL
history, new Shodan data, changed versions) and write the full current result
to `/workspace/recon/<domain>/` as usual, marking in `SUMMARY.md` what is new
since the earlier scan. Do not write into `/workspace/known`.

| What | How |
|---|---|
| Passive subdomains | `subfinder -d D -all -silent` (see `subfinder`) |
| Certificate transparency | `curl -s --retry 3 -m 120 "https://crt.sh/?q=%25.D&output=json" \| jq -r '.[].name_value' \| sed 's/^\*\.//' \| sort -u` |
| Archive hostnames | hosts in the URL history (below): `cut -d/ -f3 \| cut -d: -f1 \| sort -u` |
| Permutations (deep) | `alterx -l names.txt -silent \| dnsx -silent -rl 50`; skip when a random name resolves (wildcard DNS) |
| Brute force (deep) | `dnsx -d D -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt -silent -rl 50` |
| Resolution and CNAMEs | `dnsx -l names.txt -a -cname -resp -json -silent -rl 50 -o resolved.jsonl` |
| Takeover candidates | CNAMEs to third-party services that do not resolve, and `subzy run --targets resolved.txt --hide_fails`: hand them to the takeover agent |
| Live hosts, tech, versions | `httpx` with status, title, tech, server, CDN, redirect, TLS grab (see `httpx`) |
| TLS SANs | `tlsx -l resolved.txt -san -cn -silent -resp-only`: new names go back through resolution |
| Shodan | every resolved IP through InternetDB (free), banners of the non-CDN ones, certificate/org/favicon searches, exposed services, origin IPs behind the CDN (see `shodan`; `$SHODAN_API_KEY` is set when a key is configured) |
| Ports | `naabu -list resolved.txt -top-ports 100 -exclude-cdn -rate 100` where the program allows it (see `naabu`), `nmap -sV` on what answers |
| URL history | `gau --subs --providers wayback,commoncrawl,otx,urlscan D` and `waybackurls D`, merged, `uro` to de-duplicate |
| Crawl | `katana` on every app host, JavaScript parsing on (see `katana`); `gospider` as a second crawler |
| JavaScript | every script from history and crawl: endpoints, secrets, source maps (see `javascript_analysis`) |
| Hidden parameters | `arjun` on the main pages and API routes (see `parameter_discovery`) |
| Hidden endpoints | the continuous hidden-surface hunter: target-built and generated wordlists, technology and Assetnote lists, kiterunner, source maps and every JS chunk (see `hidden_surface`) |
| Screenshots | `gowitness` over live hosts to triage at a glance (`vhost_and_visual_recon`) |
| Versions to CVEs | `tech_detect` on captured responses, then `cve_queue` |
| Leaks | dorks, GitHub, pastes, buckets: the leak hunter (`search_dorks`) |

**Sort URLs by bug class** (from history and crawl, after `uro`), one file each, and hand each file to the matching tester:

```bash
O=/workspace/recon/D/urls; U=$O/all.txt; mkdir -p $O   # all.txt: history + crawl, after uro
grep -iE '\.(env|sql|bak|old|backup|orig|swp|zip|tar|t?gz|rar|7z|log|conf|cfg|ini|ya?ml|toml|db|sqlite3?|mdb|pem|key|p12|pfx|jks|ovpn|kdbx|htpasswd|xlsx?|csv|dump|properties)(\?|$)|/\.(git|svn|env|aws|npmrc)|web\.config|wp-config|phpinfo|server-status|/actuator|heapdump|id_rsa|docker-compose|elmah\.axd|trace\.axd' $U > $O/sensitive_file.txt
grep -iE '\.js(\?|$)' $U > $O/js.txt
grep -iE '/api/|/v[0-9]+/|/rest/|/graphql|/gql|swagger|openapi|api-docs|/wp-json/|/odata|/rpc|\.wsdl' $U > $O/api.txt
grep -iE 'login|signin|sso|saml|oauth|oidc|authorize|/token|register|signup|password|reset|forgot|/admin|/account|/mfa|/2fa' $U > $O/auth.txt
grep -iE 'upload|import|attachment' $U > $O/upload.txt
grep -iE '[?&](url|uri|redirect|redirect_uri|redirect_url|return|return_to|returnurl|next|goto|dest|destination|continue|redir|forward|success_url|callback_url|r|u)=' $U > $O/redirect.txt
grep -iE '[?&](url|uri|host|domain|site|feed|fetch|proxy|callback|webhook|image|img|image_url|src|source|load|link|request|remote|endpoint|server|target|file_url|pdf_url|avatar_url)=' $U > $O/ssrf.txt
grep -iE '[?&](file|path|page|template|include|inc|doc|document|folder|dir|download|filename|filepath|lang|view|layout|style)=' $U > $O/lfi.txt
grep -iE '[?&](id|select|report|query|search|cat|category|sort|order|orderby|column|col|table|pid|page_id|product|product_id|num|year|month|type|where|filter)=' $U > $O/sqli.txt
grep -iE '[?&](q|s|search|query|keyword|term|name|message|msg|comment|title|text|callback|jsonp|error|err|description|html|body)=' $U > $O/xss.txt
grep -iE '[?&](id|uid|user_id|userid|account|account_id|order_id|invoice|invoice_id|doc_id|document_id|file_id|profile_id|customer_id|member_id|report_id|ticket_id)=' $U > $O/idor.txt
grep -iE '[?&](cmd|exec|command|execute|ping|ip|daemon|process|run|code|shell|func|function|arg|payload)=' $U > $O/rce.txt
grep -iE '[?&](template|tpl|preview|content|render)=' $U > $O/ssti.txt
grep -iE '[?&](debug|test|dev|env|config|verbose|trace|show_errors|mode)=' $U > $O/debug.txt
```

Check `sensitive_file.txt` live (`httpx -l ... -mc 200 -cl`) and, for what is gone, the archived copy (`https://web.archive.org/web/2id_/<url>`): each real one is a lead.

**Record as you go.** Keep the raw output in the recon layout. Write one fact note per apex (category `wiki`, tags `recon`, the apex): the live hosts with a one-word tier each (`app` serves an application, `static` is static or marketing content, `redirect` goes to another host, `dead` does not answer), the stack, and the endpoints worth testing. Write one lead note per lead (live sensitive file, secret, takeover candidate, open bucket, admin or staging host): `create_note(category="findings", tags=["lead", <host>], title="lead: …", content=<what and where>)`. Testers start from these notes. Tell root when each checklist line is done, with counts.

**End with `SUMMARY.md`.** Counts per checklist line, then the things that look
interesting, each with its file and why: hosts named `admin`, `staging`, `dev`,
`internal`, `old`, `v1`, `beta`, `jenkins`, `grafana`, `kibana`; hosts that
answer 401/403 or a login on the root; default pages and directory listings;
non-standard ports and exposed services (Shodan, naabu); origin IPs; old
framework or server versions; API docs (`swagger`, `openapi`, `graphql`);
sensitive files still live or archived; JavaScript with internal hosts, keys or
admin routes; parameters that take URLs, paths or templates. Record each as a
lead note (tag `lead`). This list is what the access agent and the testers
start from.

## Attack Surface

- Hosts discoverable via issued certificates (CT logs) but absent from DNS brute force
- Internal/staging/pre-prod hostnames leaked in certificate SAN lists
- Sibling and acquisition domains sharing certificates, ASNs, or IP ranges with the seed
- Wildcard and short-lived certs revealing naming conventions (`*.internal.example.com`, `k8s-*`, `argocd.*`)
- ASN-owned IP ranges hosting services with no DNS name at all
- Virtual hosts co-located on shared IPs (multiple apps behind one address)
- Non-HTTP services on discovered hosts (databases, brokers, admin ports)

## High-Value Sources

### Certificate Transparency (CT)

CT logs record nearly every publicly-trusted certificate. Query by domain (matches SAN/CN) and by organization name.

- **crt.sh** (free, no key):
  - By domain incl. subdomains: `curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sed 's/^\*\.//' | sort -u`
  - By organization: `https://crt.sh/?O=Example+Inc&output=json`
- **Censys / Shodan / Fofa** (API keys): search certs by `parsed.names`, `parsed.subject.organization`, or a specific `fingerprint_sha256`, then pivot to every host serving that cert.
- Cross-check multiple indexes (`certspotter`, Google CT, `chaos`) — no single log is complete.
- **Wildcards** (`*.corp.example.com`) reveal internal naming schemes even when individual hosts resolve privately; use them to seed targeted guesses (`grafana.corp`, `ci.corp`, `vault.corp`).

### TLS Certificate SAN/CN

- **SAN expansion**: one cert often lists many hostnames (marketing + api + admin + internal) — extract every SAN, not just the queried name.
- **Shared-cert pivot**: the same cert fingerprint served on multiple IPs ties disparate assets to one owner.
- **Issuer/org pivot**: certs sharing `subject.organization`/`organizationalUnit` frequently belong to the same target.
- **Active read** catches names never submitted to public CT: `echo | openssl s_client -connect HOST:443 -servername HOST 2>/dev/null | openssl x509 -noout -text | grep -A1 'Subject Alternative Name'`
- **Internal leak signal**: SANs like `localhost`, `*.internal`, `*.svc.cluster.local`, `*.local`, or RFC1918-style names on a public cert expose internal naming and sometimes internal services fronted publicly.

### Passive DNS

- Forward-resolve every name (A/AAAA/CNAME); keep CNAME chains — they reveal third-party providers and CDNs.
- **Reverse DNS (PTR)** on discovered IPs surfaces co-located hostnames.
- **Historical/passive DNS** (SecurityTrails, VirusTotal, `chaos`, passivedns providers) recovers names that no longer resolve but may still front live infra.

### ASN & IP Ranges

- Map a known IP to its ASN and netblock: `whois -h whois.cymru.com " -v <IP>"` or a BGP/ASN lookup.
- If the org runs its own ASN, enumerate all announced prefixes and treat them as candidate assets.
- For cloud-hosted targets the IP belongs to the provider, not the org — pivot via cert/vhost instead of netblock.

## Recommended Tooling

These tools are available in the sandbox and are pipeline-friendly with JSON output:

- **`subfinder`** — passive subdomain aggregation across many sources incl. CT: `subfinder -d example.com -all -recursive -silent -oJ -o subs.jsonl`
- **`httpx`** — live probing plus cert/SAN grab in one pass: `httpx -l hosts.txt -tls-grab -json` (see methodology).
- **`naabu`** — port sweep for non-HTTP services: `naabu -list hosts.txt -top-ports 100 -verify -silent`
- **`curl` + `jq`** — direct **crt.sh** JSON queries for CT (no key needed) and other index APIs.
- **`openssl s_client`** — active read of a live host's cert to extract SANs/CN.
- **`dig`** / **`nslookup`** — forward/reverse (PTR) resolution and CNAME chains.
- **`whois`** — ASN/netblock lookups (e.g. `whois -h whois.cymru.com`).

Cross-source results — CT + passive DNS + `subfinder` together beat any single source. If you need a tool that is not installed, install it into the sandbox at runtime.

## Key Techniques

### Iterative Seed Expansion

Every new name, PTR result, CNAME target, and cert SAN becomes a fresh seed. Loop CT → SAN extraction → passive DNS → ASN/range expansion until the asset set stops growing.

### Cert-Fingerprint Pivoting

Search Censys/Shodan by a cert's `fingerprint_sha256` to find every other host presenting the same certificate — the strongest cross-asset link for tying acquisitions and shadow infra to the target.

### Naming-Convention Inference

Wildcard SANs and observed hostnames expose the org's naming scheme; generate targeted candidates from it (`<service>.<env>.example.com`) rather than blind brute force.

### IP-First Discovery

For ASN-owned ranges, sweep IPs directly with `naabu`/`httpx` and read served certs (`httpx -tls-grab`, or `openssl s_client`) to find services that have no DNS name at all.

## Advanced Techniques

- **Active SAN harvesting** across whole ranges with `httpx -tls-grab` (or `openssl s_client`) recovers internal hostnames never logged to public CT.
- **Favicon and response hashing** (`httpx -favicon`, hash pivots in Shodan) clusters instances of the same app across unrelated hostnames.
- **Vhost differentials**: probe a single IP with multiple `Host:` values to unmask co-located apps behind one address.
- **Historical CT/DNS diffing** highlights recently issued certs and newly appearing hosts — high-signal for fresh or misconfigured deployments.

## Consolidation & Probing

1. **Dedupe** names and IPs into one inventory; record source(s) per asset for confidence.
2. **Live probe** with `httpx`, capturing status/title/tech/server and cert SANs in one pass — each grabbed SAN feeds back as a new seed:
   `httpx -l hosts.txt -sc -title -server -td -tls-grab -json -o assets.jsonl`
3. **Classify** assets by function from title/tech/path signals: app, API, marketing, auth, CI/CD, observability, storage, admin, VCS, mail. Cluster by role, not by a specific product.
4. **Port sweep** interesting hosts with `naabu` for non-HTTP services (DBs, caches, brokers, mgmt ports).
5. **Prioritize** by exposure and value, then hand each finding to the right specialist skill:
   - Exposed dashboards / debug / observability / metadata leaks → `information_disclosure`
   - Login/admin panels with default or weak creds → `weak_password_detection`
   - Dangling DNS / unclaimed provider resources → `subdomain_takeover`
   - Cloud consoles/metadata surfaces → `aws` / `gcp` / `kubernetes`

## Testing Methodology

1. **Seed** - domains, org/legal names, known IPs, email domains, code-host org
2. **Certificate transparency** - pull all logged certs per seed domain and org name (crt.sh, Censys/Shodan)
3. **SAN/CN extraction** - parse every Subject CN and SAN with `httpx -tls-grab` (or `openssl s_client`); each new name is a new seed
4. **Passive DNS** - resolve forward and reverse with `dig`; harvest historical records
5. **ASN/IP mapping** - `whois` the netblock/ASN to expand owned ranges, then sweep for live hosts
6. **Active TLS pivot** - `httpx -tls-grab` on live IPs/ports to grab SANs missing from public CT
7. **Consolidate & probe** - dedupe, `httpx` probe, classify, and route to specialists

## Validation

1. Confirm each discovered asset actually resolves and serves content (live `httpx` result, not just a passive hit)
2. Attribute assets to the target via matching cert org, shared cert fingerprint, or DNS under a seed domain
3. Deduplicate vhost aliases and CDN edges down to distinct origins so the surface is not inflated
4. Record provenance (which source produced each asset) for reproducibility

## False Positives

- CDN/edge hostnames and provider default names that are not org-owned
- Shared-hosting neighbors on the same IP (vhost co-tenancy, not the target's asset)
- Stale historical DNS entries pointing at reassigned infrastructure
- Wildcard-cert-implied hostnames that never actually resolve or serve content

## Impact

- Expanded attack surface: forgotten, staging, and internal-named hosts brute force misses
- Discovery of misconfigured or unauthenticated services fronted by leaked internal hostnames
- Attribution of shadow infra, acquisitions, and sibling domains to the target
- A prioritized, classified inventory that feeds every downstream specialist skill

## Pro Tips

1. Loop the pipeline — every SAN, PTR, and CNAME target is a new seed until the set converges.
2. crt.sh is the cheapest high-yield source (no key); Censys/Shodan add cert-fingerprint and vhost pivoting when keys exist.
3. Always cert-grab live hosts with `httpx -tls-grab` (or `openssl s_client`) — active SANs catch internal hostnames never sent to public CT.
4. Internal-looking SANs (`*.internal`, `*.svc.cluster.local`, staging names) are the highest-signal leads.
5. Wildcard SANs reveal naming conventions — seed targeted guesses instead of blind brute force.
6. Cluster by function, not product name, so the workflow generalizes to any exposed service.
7. Keep JSON output throughout so stages chain cleanly (`subfinder` → `dig` → `httpx` → `naabu`).

## Triage reality

- Discovery is never the finding. What gets paid is what an asset exposes: an unauthenticated admin panel, a vulnerable version reproduced, data, a takeover. Confirm each asset belongs to the program (scope, ownership evidence) before testing it — out-of-scope assets are the most common reason reports are closed.
- Next steps per asset: `reconnaissance/vhost_and_visual_recon` (triage), `technologies/exposed_services`, `subdomain_takeover`, `reconnaissance/version_hunting`.
