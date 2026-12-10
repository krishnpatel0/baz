---
name: shodan
description: Shodan in recon — every exposed service, port, banner, certificate and known CVE of the target's hosts and IPs without sending a packet to them; origin IPs behind CDNs, forgotten hosts, exposed admin and data services, credit-aware commands
---

# Shodan

Shodan has already scanned the internet. It tells you, without touching the
target, what every one of its IPs exposes: open ports, service banners,
products and versions, TLS certificates (and the names in them), HTTP titles,
favicon hashes, and the CVEs those versions carry. Hunters use it for four
things that pay:

1. **Forgotten and hidden hosts**: IPs serving the target's certificate or
   title that no DNS name points at any more (staging, old versions, origins).
2. **Origin behind the CDN/WAF**: the raw IP that answers for `www.target.com`
   lets you test the application with no WAF in the way.
3. **Exposed services**: Elasticsearch, Kibana, Jenkins, Grafana, Prometheus,
   Redis, MongoDB, Docker/Kubernetes APIs, RDP/SSH with banners, `.git` and
   directory listings on non-standard ports.
4. **Versions to CVEs**: product and version per port, plus Shodan's own
   `vulns` list, straight into `cve_queue`.

Shodan is passive. Its on-demand scan API (`/shodan/scan`) makes Shodan scan
the target for you: **never use it**.

## Key and credits

The key is in the sandbox as `$SHODAN_API_KEY` (check: `[ -n "$SHODAN_API_KEY" ] && echo yes`).
Without it, use only InternetDB (below). The plan has about 100 query credits a
month shared by every scan, so spend them where they pay:

| Call | Credits |
|---|---|
| `internetdb.shodan.io/<ip>` (no key) | free |
| `/shodan/host/<ip>` | free |
| `/shodan/host/count?query=…&facets=…` | free |
| `/dns/resolve`, `/dns/reverse` | free |
| `/shodan/host/search?query=…` | 1 per page of 100 with filters |
| `/dns/domain/<domain>` | 1 |

Always `count` a query first (free); `search` only when the count is worth a
page; never page past what you need. Spend at most ~20 credits per scan.

```bash
S=/workspace/recon/D/shodan; mkdir -p $S
sh_count()  { curl -s -m 30 "https://api.shodan.io/shodan/host/count?key=$SHODAN_API_KEY&query=$(jq -rn --arg q "$1" '$q|@uri')&facets=${2:-port:20,product:20,org:10}"; }
sh_search() { curl -s -m 60 "https://api.shodan.io/shodan/host/search?key=$SHODAN_API_KEY&query=$(jq -rn --arg q "$1" '$q|@uri')&page=${2:-1}&minify=false"; }
sh_host()   { curl -s -m 30 "https://api.shodan.io/shodan/host/$1?key=$SHODAN_API_KEY"; }
idb()       { curl -s -m 15 "https://internetdb.shodan.io/$1"; }
sh_credits(){ curl -s -m 15 "https://api.shodan.io/api-info?key=$SHODAN_API_KEY" | jq -c '{query_credits}'; }
```

Shodan traffic does not go through the proxy and is not target traffic: no
rate limit to the target applies, but keep it sequential.

## The recon pass (host agent, after resolution)

Do these in order, saving every raw response under `$S`.

**1. Every resolved IP through InternetDB (free).**

```bash
cut -d' ' -f1 resolved_ips.txt | sort -u | while read ip; do
  idb "$ip" | jq -c --arg ip "$ip" 'select(.ports) | . + {ip:$ip}'; sleep 0.3
done > $S/internetdb.jsonl
jq -r 'select((.tags|index("cdn"))|not) | "\(.ip) \(.ports|join(",")) \(.cpes|join(" ")) \(.vulns|join(","))"' $S/internetdb.jsonl
```

Ports beyond 80/443 on a non-CDN IP are new surface; `cpes` are versions for
`cve_queue`; `vulns` are CVE candidates (unverified: Shodan matches versions,
it does not test).

**2. Full banners for the interesting IPs (free).** `sh_host <ip>` for each
non-CDN IP with unusual ports or vulns; keep `data[].port`, `product`,
`version`, `http.title`, `http.server`, `ssl.cert.subject`,
`ssl.cert.extensions` names, and `hostnames`.

**3. Organisation-wide searches (count first, then one page).**

| Goal | Query |
|---|---|
| Hosts presenting the target's certificate | `ssl.cert.subject.cn:"D"` and `ssl:"D"` (matches SANs) |
| Everything on the target's organisation | `org:"Target Inc"` (from the certificate's O= or whois) |
| Their netblocks | `net:203.0.113.0/24`, `asn:AS12345` (only ranges proven to be theirs) |
| Same app on other IPs | `http.favicon.hash:<mmh3>` (hash with `httpx -favicon` or `origin_and_waf`) |
| Same page elsewhere | `http.title:"Exact Title"`, `http.html:"unique-analytics-id"` |
| Hostnames Shodan saw | `hostname:"D"` |

Add a filter to narrow when a count is large: `port:9200`, `product:"Jenkins"`,
`http.status:200`, `-tag:cdn`, `has_vuln:true` (`vuln:` needs a higher plan).

**4. Exposed-service hunt on the target's own assets** (append to a query from
step 3, e.g. `ssl:"D" port:9200`): `product:"Elastic"`, `product:"Kibana"`,
`http.title:"Grafana"`, `http.title:"Dashboard [Jenkins]"`, `product:"Redis"`,
`product:"MongoDB"`, `"Docker" port:2375`, `port:10250` (kubelet),
`port:6443`, `http.title:"Index of /"`, `http.title:"phpMyAdmin"`,
`http.title:"Swagger UI"`, `port:9090 http.title:"Prometheus"`,
`port:5601`, `port:8080 http.title:"Apache Tomcat"`. Use the `facets` of a
count (`product`, `port`, `http.title`) to see what is there before searching.

**5. Origin IPs.** For each app host behind a CDN, look for its certificate,
favicon or title on a non-CDN IP (step 3 queries with `-tag:cdn`), then check
the candidate answers for the hostname:

```bash
curl -sk -m 10 --resolve www.D:443:<ip> https://www.D/ -o /dev/null -w '%{http_code} %{size_download}\n'
```

A matching response is an origin: record it as a lead and hand it to the
access agent (`exploitation/forbidden_and_hidden`) and the testers, who test
through it with no WAF.

## Scope and recording

- An IP is in scope only when it is the target's (its certificate, its
  hostname, its netblock) and the program covers it. Shared hosting and CDN
  edges are not the target. On a program, check
  `/workspace/program/scope.json` and the exclusions before recording.
- Notes: new hostnames and IP-only services (with the port,
  `http://203.0.113.7:8080`) go into the apex's recon fact note; exposed
  services, origin IPs and version CVEs become lead notes (tags `lead`, `shodan`).
- Versions: `cve_queue` with the product and version Shodan reported, then
  confirm on the live service before calling it a finding.
- Write `$S/summary.md`: credits used, non-CDN IPs, unusual ports, exposed
  services, origins, CVE candidates.

## Triage reality

A Shodan result is a lead, never a finding: banners are stale (scanned days or
weeks ago), versions are guessed, `vulns` are version matches. What pays is the
live proof: the Elasticsearch index that returns customer data today, the
Jenkins script console that runs a command, the origin that serves the admin
panel the WAF blocked.
