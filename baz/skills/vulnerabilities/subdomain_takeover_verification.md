---
name: subdomain_takeover_verification
description: Verifying that a dangling DNS record is really claimable — per-provider fingerprints and claim conditions, false positives, and proof without taking over anything
---

# Subdomain Takeover — Verification

> A dangling DNS record pointing at a claimable service is a takeover. The skill
> is *verifying claimability* — most "vulnerable" subdomains are actually
> reserved by the provider, and a false positive here is embarrassing in both
> directions.

## The chain

```
sub.example.com  ──CNAME──►  example.s3.amazonaws.com   (bucket deleted)
      │                              │
      │ DNS resolves                 │ 404 NoSuchBucket
      ▼                              ▼
   anyone can create the bucket  ──►  sub.example.com serves ATTACKER CONTENT
```

Takeover requires: the record is dangling (target gone), **and** the provider
lets a third party claim that exact resource name, **and** the provider's edge
serves it for the original hostname.

## Fingerprint table — the load-bearing part

| Service | DNS record | Dangling response | Claimable? |
|---|---|---|---|
| AWS S3 | CNAME/A → `*.s3.amazonaws.com` | `NoSuchBucket` (XML) | **yes** — recreate the bucket |
| AWS CloudFront | CNAME → `*.cloudfront.net` | `Bad request` / missing distribution | **no** — distribution IDs are account-bound |
| Azure CDN | CNAME → `*.azureedge.net` | `404 Not Found` | **no** on `*.azureedge.net` (reserved); **yes** historically on custom |
| Azure Websites | CNAME → `*.azurewebsites.net` | `404 Site Not Found` | **yes**, if custom domain not reserved |
| GitHub Pages | CNAME → `*.github.io` | `404 There isn't a GitHub Pages site here` | **yes**, if repo pages not claimed |
| Heroku | CNAME → `*.herokudns.com` | `No such app` | **yes** |
| Fastly | CNAME → `*.fastly.net` | `Fastly error: unknown domain` | **yes** |
| Surge.sh | CNAME → `*.surge.sh` | `project not found` | **yes** |
| Netlify | CNAME → `*.netlify.app` | `Not Found - Request ID` | **yes** |
| Vercel | CNAME → `*.vercel.app` / `cname.vercel-dns.com` | `DEPLOYMENT_NOT_FOUND` | **yes** |
| Bitbucket | CNAME → `*.bitbucket.io` | `Repository not found` | **yes** |
| Shopify | CNAME → `*.myshopify.com` | `Sorry, this shop is currently unavailable` | **no** — reserved |
| Tumblr | CNAME → `domains.tumblr.com` | `There's nothing here.` | **yes** |
| Zendesk | CNAME → `*.zendesk.com` | `Help Center Closed` | **yes** |
| Firebase | CNAME → `*.web.app` | `Site Not Found` | **yes** |
| Readme.io | CNAME → `custom.readme.io` | `Project doesnt exist... yet` | **yes** |
| Tilda | CNAME → `*.tildacdn.com` | `Please renew your subscription` | varies |
| Agile CRM | CNAME → `*.agilecrm.com` | `Sorry, page not found` | yes |
| Pingdom | CNAME → `stats.pingdom.com` | `pingdom`-branded 404 | no |

**The fingerprint is the response body**, not the status code. Many of these
return 404 for both claimed and unclaimed states.

The "Claimable?" column ages fast: Heroku, Vercel, Netlify, Fastly and others
have added TXT or ownership verification for custom domains at various points.
Before rating, check the provider's current state with `web_search`
("can-i-take-over-xyz <provider>" and the provider's custom-domain docs) and
say which source you relied on.

## The verification procedure — in order

1. **Enumerate** — collect every subdomain (crt.sh, `subfinder`, amass, the dork
   arsenal's `sf-subdomains`).
2. **Resolve** — find records pointing at provider edges. `dig +short CNAME`.
3. **Fingerprint** — fetch `http://sub.example.com/` (both schemes); match the
   body against the table.
4. **Verify claimability** — the step everyone skips:
   - S3: bucket names are global. `curl -s https://<bucket>.s3.amazonaws.com/`
     returning `<Code>NoSuchBucket</Code>` with `<BucketName>` equal to the
     CNAME's bucket means nobody owns that name right now; the bucket name must
     equal the hostname for website-style CNAMEs (`sub.example.com.s3-website-<region>.amazonaws.com`).
   - Azure: `dig` the CNAME target itself (`<name>.azurewebsites.net`,
     `<name>.cloudapp.net`, `<name>.trafficmanager.net`) — NXDOMAIN on the
     provider name means the resource name is free.
   - GitHub Pages: the 404 page alone is not enough; claiming means a repo with a
     `CNAME` file and the org not having verified the domain.
   - **Claiming needs an account at the provider.** The sandbox has none (no AWS
     CLI or keys, no GitHub login for this). Do not create provider accounts.
     Either ask the operator to claim (`wait_for_user` with the exact resource
     name and region), or report "dangling and unclaimed, not claimed" with the
     evidence above and the provider's current claim rules.
5. **Serve proof content** — a `BAZ-<token>` marker page, nothing more.
6. **Capture** — screenshot of the served marker at the victim hostname, DNS
   records, and the claim step.
7. **Report** with remediation: delete the DNS record *and* (where possible)
   re-register the resource yourself.

## Distinguish from lookalike findings

| Finding | Is it takeover? |
|---|---|
| CNAME to a provider, site works normally | no |
| NXDOMAIN on the hostname but CNAME exists | maybe — check the edge |
| Wildcard `*.azurewebsites.net` reserved by Microsoft | no — reserved names are safe |
| Deleted bucket recreated by a *third party already* | incident, not finding — report as abuse |

A wildcard reservation by the provider (e.g. `*.cloudfront.net`) is the most
common false positive.

## Tooling

```bash
# enumeration + fingerprints
subzy run --hide_fails --targets subs.txt
# or
nuclei -t takeovers/ -l subs.txt
# resolution detail
dig +short CNAME sub.example.com
dig +noall +answer sub.example.com CNAME
```

Both tools fingerprint bodies; verify manually anyway — their fingerprints lag
provider changes.

## Proof standard

| Claim | Evidence |
|---|---|
| dangling record | `dig` output showing the CNAME + provider 404 |
| claimable | the provider accepting a claim of that exact resource, or (unclaimed) the provider-side evidence that the name is free plus its current claim rules |
| served | screenshot of `BAZ-<token>` served at `sub.example.com` |
| scope | hostname was in the program's scope, or apex was |

The claim step is what separates a finding from a "dangling DNS" observation.

## Cleanup

Delete the claim (bucket/repo/pages site) immediately after capture and verify
the hostname stops serving your marker. Note both actions in the report.

## Anti-patterns

- Reporting every 404 as takeover — reserved domains are everywhere
- Fingerprinting from a screenshot of someone else's blog post
- Skipping the claim step because it "obviously would work"
- Leaving claimed resources live

## Real-world patterns

- Uber #219205 — the classic escalation: takeover of a subdomain trusted by auth.uber.com → authentication bypass.
- Ubiquiti #172137 — SSO bypass through a taken-over subdomain.
- HackerOne #1598347 — deleted S3 bucket still referenced by a live page → stored XSS.

These show why verification should note **what trusts the subdomain** (cookies,
OAuth/CSP/CORS allowlists, script includes) — that decides severity.

## Tells from disclosed reports

- **The "Claimable?" column is stale for some providers.** Ubiquiti #145224/#210188 and Uber #175070 claimed `*.cloudfront.net`-pointed hostnames by adding the hostname as an alternate domain on their own distribution, and Shopify store hostnames were claimed in 2023 (Mars #1851886). Both are marked "no" above. Treat the table as a starting hypothesis and test with the provider's current onboarding flow.
- **Dangling A records to released cloud IPs count.** An A record to a terminated EC2 IP was taken by allocating instances until the address matched, then serving a marker on port 80 (Shopify `turn.` #1295497, DoD #1296366, 8x8 `jitsi.net` #1197013). Signal: the IP serves a certificate for an unrelated company (HackerOne `vpn.inverselink.com` #1112679 was reported but the IP was another tenant's, so there was nothing to claim yet). Say "dangling, not claimed" in that case.
- **NS and registrar-level dangling is full-zone control.** Deleted Route 53 zone behind NS records (`k8s.io` canary subdomain, $250, #746000) and a `SERVFAIL` apex whose registrar zone was never created (`reddit.ru`, $500, #1226891) let the reporter recreate the zone, add TXT/MX/A, and receive mail and DCV email for certificates. `dig NS` on every subdomain and look for SERVFAIL/REFUSED, not only NXDOMAIN or 404.
- **CNAME target on an unregistered or expired domain.** NXDOMAIN on the CNAME target (a TLD nobody registered, Affirm #1312365; a `.ro` domain buyable for 9 EUR, Twitter `readfu.com` #1073114) is claimable by registering the target. Check `whois`/registrar availability for each CNAME target's apex, not only provider names.
- **Trailing dot trick on hosted-docs products.** GitBook accepted `coding-exercises.udemy.com.` as a custom domain while the DNS record was live, so a takeover and stored XSS worked on the dotted hostname (Udemy #223625). Try the FQDN with a trailing dot on providers that normalise hostnames loosely.
- **Common additional fingerprints seen in reports:** Fastly `unknown domain` (Snapchat `sc-cdn.net` $3,000 #154425; GitLab's `gl-canary.freetls.fastly.net` was in gitlab.com's CSP `connect-src` $200 #716677), Marketo `mktoweb.com` landing-page CNAMEs (Acronis #1018790), Webflow (#952166), HubSpot (Roblox #335330), Uberflip `read.uberflip.com` "Non-hub domain" (HackerOne #863551), BrandPad (zen.ly $750), UserVoice (#269109), Ghost.io, Modulus.io, Wix and Shoplo (Uber #1116545), SendGrid link/inbound-mail CNAMEs (Smule #2567048), GitLab Pages with no ownership check (#2523677), GitHub Pages (new.rubyonrails.org #1429148), Squarespace custom domains (Imgur #1527405).
- **S3 buckets referenced outside DNS.** `brave-apt` was a deleted bucket named in Linux install docs and forum posts for the Brave apt repo; claiming it would have let an attacker serve packages (#1791558). Also search the target's docs, installers, CSP headers and JS for `*.s3.amazonaws.com/<bucket>` names that return `NoSuchBucket`.
- **Severity follows what trusts the hostname, and reports without it were mostly unpaid.** Roblox #335330 argued `.ROBLOSECURITY` is scoped to `*.roblox.com` and that `devrel.` was in the chat CORS allowlist; Uber #219205 and Ubiquiti #172137 chained to SSO/auth bypass; CSP-allowlisted hosts (GitLab #716677) enable script loading. Bare "I claimed a page" takeovers of unused marketing hosts paid roughly $100-$1,000 (Lystit storybook S3 $1,000, Affirm $500, Zomans VPN $350); many large batches got nothing.
- **Some claims stop at a paywall or fail.** Imgur's Squarespace claim stopped at "upgrade to use a custom domain" (the reporter showed the domain in their account dashboard, #1527405, unpaid); a Google Workspace `ghs.googlehosted.com` claim for `docs.jitsi.net` was titled "unsuccessful" (8x8 #1354066). Label what was and was not proven.

