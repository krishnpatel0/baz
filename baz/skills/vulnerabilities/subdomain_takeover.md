---
name: subdomain-takeover
description: Subdomain takeover testing for dangling DNS records and unclaimed cloud resources
---

# Subdomain Takeover

Subdomain takeover lets an attacker serve content from a trusted subdomain by claiming resources referenced by dangling DNS (CNAME/A/ALIAS/NS) or mis-bound provider configurations. Consequences include phishing on a trusted origin, cookie and CORS pivot, OAuth redirect abuse, and CDN cache poisoning.

Use `infrastructure_lifecycle` instead for expired registrable domains, MX/recovery identity, update/control endpoints, or long-lived software consumers. Provider error fingerprints are leads; confirm current claimability and custom-domain ownership requirements from authoritative provider behavior/documentation.

## Attack Surface

- Dangling CNAME/A/ALIAS to third-party services (hosting, storage, serverless, CDN)
- Orphaned NS delegations (child zones with abandoned/expired nameservers)
- Decommissioned SaaS integrations (support, docs, marketing, forms) referenced via CNAME
- CDN "alternate domain" mappings (CloudFront/Fastly/Azure CDN) lacking ownership verification
- Storage and static hosting endpoints (S3/Blob/GCS buckets, GitHub/GitLab Pages)

## Reconnaissance

### Enumeration Pipeline

- Subdomain inventory: combine CT (crt.sh APIs), passive DNS sources, in-house asset lists, IaC/terraform outputs
- Resolver sweep: use IPv4/IPv6-aware resolvers; track NXDOMAIN vs SERVFAIL vs provider-branded 4xx/5xx
- Record graph: build a CNAME graph and collapse chains to identify external endpoints

### DNS Indicators

- CNAME targets ending in provider domains: `github.io`, `amazonaws.com`, `cloudfront.net`, `azurewebsites.net`, `blob.core.windows.net`, `fastly.net`, `vercel.app`, `netlify.app`, `herokudns.com`, `trafficmanager.net`, `azureedge.net`, `akamaized.net`
- Orphaned NS: subzone delegated to nameservers on a domain that has expired or no longer hosts authoritative servers
- MX to third-party mail providers with decommissioned domains
- TXT/verification artifacts (`asuid`, `_dnsauth`, `_github-pages-challenge`) suggesting previous external bindings

### HTTP Fingerprints

Service-specific unclaimed messages (examples):
- **GitHub Pages**: "There isn't a GitHub Pages site here."
- **Fastly**: "Fastly error: unknown domain"
- **Heroku**: "No such app" or "There's nothing here, yet."
- **S3 static site**: "NoSuchBucket" / "The specified bucket does not exist"
- **CloudFront**: 403/400 with "The request could not be satisfied"
- **Azure App Service**: default 404 for azurewebsites.net unless custom-domain verified
- **Shopify**: "Sorry, this shop is currently unavailable"

TLS clues: certificate CN/SAN referencing provider default host instead of the custom subdomain

## Key Vulnerabilities

### Claim Third-Party Resource

- Create the resource with the exact required name:
  - Storage/hosting: S3 bucket "sub.example.com" (website endpoint)
  - Pages hosting: create repo/site and add the custom domain
  - Serverless/app hosting: create app/site matching the target hostname

### CDN Alternate Domains

- Add the victim subdomain as an alternate domain on your CDN distribution if the provider does not enforce domain ownership checks
- Upload a TLS cert or use managed cert issuance

### NS Delegation Takeover

- If a child zone is delegated to nameservers under an expired domain, register that domain and host authoritative NS
- Publish records to control all hosts under the delegated subzone

### Mail Surface

- If MX points to a decommissioned provider, takeover could enable email receipt for that subdomain

## Advanced Techniques

### Blind and Cache Channels

- CDN edge behavior: 404/421 vs 403 differentials reveal whether an alt name is partially configured
- Cache poisoning: once taken over, exploit cache keys to persist malicious responses

### CT and TLS

- Use CT logs to detect unexpected certificate issuance for your subdomain
- For PoC, issue a DV cert post-takeover (within scope) to produce verifiable evidence

### OAuth and Trust Chains

- If the subdomain is whitelisted as an OAuth redirect/callback or in CSP/script-src, takeover elevates to account takeover or script injection

### Verification Gaps

- Look for providers that accept domain binding prior to TXT verification
- Race windows: re-claim resource names immediately after victim deletion

### Wildcards and Fallbacks

- Wildcard CNAMEs to providers may expose unbounded subdomains
- Fallback origins: CDNs configured with multiple origins may expose unknown-domain responses

## Special Contexts

### Storage and Static

- S3/GCS/Azure Blob static sites: bucket naming constraints dictate whether a bucket can match hostname
- Website vs API endpoints differ in claimability and fingerprints

### Serverless and Hosting

- GitHub/GitLab Pages, Netlify, Vercel, Azure Static Web Apps: domain binding flows vary
- Most require TXT now, but historical projects may not

### CDN and Edge

- CloudFront/Fastly/Azure CDN/Akamai: alternate domain verification differs
- Some products historically allowed alt-domain claims without proof

### DNS Delegations

- Child-zone NS delegations outrank parent records
- Control of delegated NS yields full control of all hosts below that label

## Testing Methodology

1. **Enumerate subdomains** - Aggregate CT logs, passive DNS, and org inventory
2. **Resolve DNS** - All RR types: A/AAAA, CNAME, NS, MX, TXT; keep CNAME chains
3. **HTTP/TLS probe** - Capture status, body, error text, Server headers, certificate SANs
4. **Fingerprint providers** - Map known "unclaimed/missing resource" signatures
5. **Attempt claim** (with authorization) - Create missing resource with exact required name
6. **Validate control** - Serve minimal unique payload; confirm over HTTPS

## Severity

- Score severity based on current claimability plus trusted-origin impact, not just a provider-branded error page
- When evaluating severity, use `web_search` (if available) for the exact provider/product to confirm whether it now enforces subdomain takeover prevention such as TXT/custom-domain ownership verification or reserved-hostname protections; if search is unavailable, do not treat that absence as evidence that the provider prevents claiming
- If you have positively confirmed the provider currently prevents third-party claiming and you cannot bypass that control, treat the finding as low severity rather than a confirmed takeover — an unconfirmed provider control is not grounds for downgrading
- Reserve high/critical severity for cases where you can claim the resource or strongly prove claimability and show meaningful impact such as OAuth redirect abuse, cookie scope abuse, CSP trust, email receipt, or NS delegation control. E.g. Elastic Beanstalk takeovers are still generally legitimate.

## False Positives

- "Unknown domain" pages that are not claimable due to enforced TXT/ownership checks
- Provider-branded default pages for valid, owned resources (not a takeover)
- Soft 404s from your own infrastructure or catch-all vhosts

## Pro Tips

1. Build a pipeline: enumerate (subfinder) → resolve (dig) → probe (httpx) → fingerprint (nuclei/custom) → verify claims
2. Maintain a current fingerprint corpus; provider messages change frequently
3. Prefer minimal PoCs: static "ownership proof" page and, where allowed, DV cert issuance
4. Monitor CT for unexpected certs on your subdomains
5. Eliminate dangling DNS in decommission workflows first
6. For NS delegations, treat any expired nameserver domain as critical
7. Use CAA to limit certificate issuance while you triage

## Probe → signal

| Probe | Vulnerable signal |
|---|---|
| `dig CNAME sub.target.com` → third-party target | CNAME to a service (S3, GitHub Pages, Heroku, Azure, Fastly, Shopify, Zendesk, ...) |
| HTTP response of the subdomain | service's "unclaimed" fingerprint ("NoSuchBucket", "There isn't a GitHub Pages site here", "No such app", Azure 404 for `*.azurewebsites.net`) |
| `dig` on the CNAME target | NXDOMAIN on the target name (e.g. deleted `*.cloudapp.net`) — claimable on some providers |
| NS delegation to a zone that no longer exists (Route53/other DNS provider) | NS takeover — create the zone and control all records |
| `subzy run --targets subs.txt` / `nuclei -tags takeover` | candidate list to verify by hand |

Fingerprint reference: the `can-i-take-over-xyz` project's per-service table
(fetch with `web_search`) — some services look vulnerable but aren't claimable.
Then follow `subdomain_takeover_verification` for safe claiming.

## Real-world patterns

`search_disclosed_reports(query="subdomain takeover <service>", vuln_class="subdomain_takeover")`:

- Uber #219205 — authentication bypass on auth.uber.com via a taken-over subdomain.
- Starbucks #665398, #661751 — takeovers of Starbucks subdomains.
- Grab #352869 — takeover via an insecure CloudFront distribution.
- Snapchat #154425 — Fastly subdomain takeover ($3,000).

## Proof standard (Baz)

- DNS record, the unclaimed fingerprint, then (only if the program permits claiming) a harmless page at a random path containing your handle and a unique token — no content at `/`, no JS beyond a static marker.
- Release the resource after triage confirms, and say so.
- Name what trusts the subdomain (cookies scoped to the parent, CORS/CSP/OAuth allowlists) — that sets severity.
- The sandbox has no provider accounts and agents must not create them: claims go through the operator (`wait_for_user` with the exact resource name), otherwise report the verified unclaimed state (`subdomain_takeover_verification` step 4).

## Triage reality

- Rejected: dangling records on services that can't be claimed, takeovers of out-of-scope domains, "possible takeover" without verification.
- Higher: subdomains in cookie scope (`.target.com`), OAuth/CSP/CORS allowlists, or used for auth (Uber #219205).

## Tells from disclosed reports
- **Marketing SaaS is the usual dangling CNAME:** HubSpot (Roblox `devrel`, used for an auth bypass), Uberflip (`read.uberflip.com`, "Non-hub domain"), Brandpad, Instapage, Unbounce, Landingi, Pantheon, Azure App Service (`*.azurewebsites.net`, Starbucks). Match the provider's "unclaimed" page text, then claim it in a free account.
- **Not only CNAMEs:** an A record to a released cloud IP (Zomato VPN host on an AWS IP), S3 bucket names in build scripts and READMEs (Reddit, Mapbox), expired social handles linked from the site (broken-link hijacking, Liberapay team accounts).
- **Raise impact before filing:** check whether the subdomain is in cookie scope, an OAuth redirect allow-list, a CSP `script-src`, a CORS allow-list or a mail SPF include. A plain defacement pays little.
- **Triagers want a non-destructive claim.** Starbucks first closed `openapi.starbucks.com` as a false positive until a harmless claimed page was shown (#241503). Show the claimed resource, not just the fingerprint.
- **Broken-link hijack counts.** A dead Heroku app linked from a blog (Panther #1379910) and an expired domain linked from the handbook (GitLab `gitxlab.com`, #2599840) were accepted at low severity: the link is only the lead, re-registration is the proof.
- **Trailing-dot and odd names.** GitBook accepted `coding-exercises.udemy.com.` (trailing dot) as a separate claim (Udemy #223625). Random-looking hostnames can be Squarespace or similar bindings that need a paid plan to serve; the "manage domain" link on the page proves the claim (Imgur #1527405).
- **Cookie and CORS scope turns it critical.** A HubSpot `devrel` takeover on Roblox read chat because `.ROBLOSECURITY` was scoped to `*.roblox.com` and `devrel` sat in a CORS allowlist (#335330). Check this before filing.
- **ANAME/redirect chains.** `blog.snapchat.com` redirected to `snapchat-blog.com`, which pointed at Tumblr; adding the domain in Tumblr settings claimed it (#171942). Follow every hop of the redirect or ALIAS chain, the last external hop is the one that dangles.
- **CloudFront and S3 region claim.** `rubygems.org/names` returned `NoSuchBucket` for `index.rubygems.org`; claiming the bucket returned `TemporaryRedirect` to a region endpoint, showing CloudFront used the wrong region, so create the bucket in the right region (#2262939, IBB). Claiming a bucket behind a CDN lets you serve and cache content on the main domain.
- **Cloud endpoints in provider-owned zones.** Mozilla's dangling records under `mozaws.net` and `mozgcp.net` were claimed by about 20 researchers in 2023-24 (medium). Check vendor-owned alternate domains, not just the brand domain.
- **Dangling MX.** Snapchat's information-disclosure reports flagged MX records pointing at dead mail providers; receiving mail for the subdomain enables password-reset capture. Test MX and SPF includes next to CNAME.
- **Often not claimable.** Fastly "unknown domain" when the parent domain is already in the owner's Fastly account (RubyGems #178409, Shopify), Webflow `proxy-ssl.webflow.com` 404 needs a paid plan (Khan Academy #399165), WordPress.com "domain mapping upgrade not found" (#295330), GitLab Pages shows content for 7 days before verification (#2523654, low), Gymshark's unclaimed Shopify staging store was claimed with a password-protected PoC (#1711890), abandoned Zendesk (8x8 #1486670), Vercel (Sifchain #1487793).
