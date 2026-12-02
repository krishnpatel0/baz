---
name: origin_and_waf
description: Getting past the CDN/WAF — fingerprinting the WAF, finding the origin server's real IP, testing the origin directly, and adapting payloads when only the WAF stands between you and a confirmed bug
---

# Origin Discovery and WAF Handling

A WAF in front of the target changes two things: payloads get blocked before
they reach the vulnerable code, and the origin may be reachable directly with
**no** WAF and sometimes no auth layer. Neither is a finding on its own. Origin
exposure is worth reporting when the origin serves something the edge protects
(admin, internal vhosts, unauthenticated APIs) or when it lets a real
vulnerability through.

## 1. Fingerprint the edge

```bash
wafw00f https://target.com
curl -sI https://target.com | grep -iE 'server|cf-ray|x-amz-cf|x-akamai|x-sucuri|x-iinfo|x-cdn|via|x-served-by'
```

| Header / behaviour | Edge |
|---|---|
| `cf-ray`, `server: cloudflare`, 403 page with Ray ID | Cloudflare |
| `x-amz-cf-id`, `via: ... CloudFront` | CloudFront (+ AWS WAF) |
| `x-akamai-*`, `server: AkamaiGHost`, reference `#18.xxx` | Akamai |
| `x-sucuri-id` | Sucuri |
| `x-iinfo`, `incap_ses_` cookie | Imperva/Incapsula |
| `x-served-by`, `fastly-*` | Fastly |
| `x-azure-ref` | Azure Front Door |

## 2. Find the origin

| Technique | How | Signal |
|---|---|---|
| DNS history | historical A records (SecurityTrails, ViewDNS, `dork_search` for the domain on passive-DNS sites) from before the CDN was added | IPs outside CDN ranges |
| Other records | `dig +short MX/TXT/SPF target.com`, `mail.`, `ftp.`, `cpanel.`, `direct.`, `origin.`, `dev.` subdomains (`subfinder` + `httpx -ip`) | mail/SPF IPs in the same netblock as the web origin |
| Certificates | search Censys/Shodan for the cert SHA-256 or `services.tls.certificates.leaf_data.subject.common_name: target.com` | hosts presenting the target's cert on raw IPs |
| Favicon hash | `python3 -c "import mmh3,requests,codecs;print(mmh3.hash(codecs.encode(requests.get('https://target.com/favicon.ico').content,'base64')))"` then Shodan `http.favicon.hash:<n>` | same favicon on a non-CDN IP |
| HTML/title fingerprint | Shodan/Censys `http.title:"Exact Title"`, unique strings/analytics ids | match |
| Server-initiated traffic | features that make the origin connect to you: webhooks, URL import, password-reset email headers (`Received:`), PDF generation, XML-RPC pingback | your listener (`interactsh`) logs the origin's egress IP (often the same host or NAT) |
| Leaks | `X-Backend-Server`, `X-Origin`, error pages, `/server-status`, debug output, Pingora/Envoy headers, JS config | internal/public origin IPs |
| ASN sweep | ASN of the company (`asset_discovery`) → `naabu` + `httpx` on its ranges with `Host: target.com` | the app answers |

Verify a candidate: request it with the right host and compare to the edge.

```bash
curl -sk --resolve target.com:443:203.0.113.10 https://target.com/ -o origin.html
curl -sk https://target.com/ -o edge.html
diff <(sed 's/[0-9a-f]\{32,\}//g' edge.html) <(sed 's/[0-9a-f]\{32,\}//g' origin.html) | head
```

Same content (modulo nonces) = origin confirmed. Then re-run the probe that the
WAF blocked against the origin, and check paths the edge denies (`/admin`, `/internal`).

## 3. When you must go through the WAF

Load `exploitation/waf_bypass`: confirm the block is the WAF, bisect the token
that trips it, then change the payload's shape (body size, content type,
encoding, parser differentials, per-class syntax). Keep request rates low —
WAFs ban IPs and that ends the test for everyone in the run.

## Real-world patterns

`search_disclosed_reports(query="origin ip cloudflare bypass")`, `query="waf bypass sql injection"`:

- Omise #687908, Kraden #1531183 — origin IPs led to exposed Grafana/PgHero and app access.
- Hemi #2991326, Liberapay #360825, SMTP2GO #1536299 — Cloudflare bypassed via origin IP (accepted where the origin served protected content or lacked controls).
- Starbucks #549355, Zomato #258582 — SQL injection proven through a WAF bypass.
- QIWI #983548 — MobileIron RCE with a WAF bypass.

## Proof standard

- Origin: the IP, how you found it, the `--resolve` request showing the same app, and the **security consequence** (a payload that the edge blocks executing at the origin; a protected path open at the origin).
- WAF bypass: the blocked request (edge block page), the bypass request, and the vulnerability's own proof (data extracted, script executed). Report it as that vulnerability, with the bypass as a detail.

## Anti-patterns

- Filing "origin IP disclosed" with nothing reachable that the edge protects. Most programs close it as informative.
- Scanning cloud provider ranges broadly for the favicon/title without scope — only test IPs you've tied to the target.
- Reporting "WAF bypass" without an underlying vulnerability.
- High-rate evasion fuzzing that gets the sandbox IP banned mid-run.
