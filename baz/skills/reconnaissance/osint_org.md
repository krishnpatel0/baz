---
name: osint_org
description: Organisation-level OSINT for bug bounty — acquisitions and brands, code and secret leaks on GitHub/GitLab/Postman/Docker Hub, employee-tool exposure, public SaaS tenants and paste/archive sources — scoped to finding in-scope assets and leaked access
---

# Organisation OSINT

Recon beyond DNS: where the company's code, credentials, tenants and forgotten
assets leak in public. The goal is in-scope assets and access, never profiling
individuals. Collect what relates to the organisation; do not dig into
employees' private lives, and never interact with people.

## Scope first

Read the program's scope: wildcard domains, acquisitions ("all assets owned by
X"), and explicit exclusions. Many OSINT finds (an employee's personal repo, a
vendor's bucket) are **out of scope** or belong to a third party — check before
testing.

## Sources and what they give

| Source | Query / tool | Gives |
|---|---|---|
| Acquisitions and brands | Crunchbase/Wikipedia/press releases via `web_search`; "© <brand>" footers; WHOIS org/registrant email reverse lookups | more root domains |
| Certificates | crt.sh by org name (`O=`), not just domain | subsidiaries' domains |
| ASN / IP space | `asset_discovery` (bgp.he.net, RIR whois) | owned netblocks |
| GitHub / GitLab | code dorks from `search_dorks` (`"target.com" password`, `org:<org> filename:.env`), org members' public repos referencing internal hosts; `trufflehog github --org=<org> --only-verified` | secrets, internal hostnames, API paths |
| Postman public workspaces | search the org/domain on postman.com/explore | collections with live tokens and internal endpoints |
| Docker Hub / GHCR / npm / PyPI | org namespaces; `docker pull` + `trufflehog docker --image org/app` | secrets baked into images, internal package names (`custom/npx_confusion`) |
| SwaggerHub / ReadMe / Stoplight | API definitions published by mistake | internal APIs |
| Archives | `gau`, `waybackurls`, Common Crawl | old endpoints, leaked tokens in URLs |
| Paste / code search | paste and code dorks from `search_dorks` (pastebin, gist, sourcegraph) | credential dumps, configs |
| SaaS tenants | `<org>.atlassian.net` (public Jira/Confluence spaces), `<org>.zendesk.com`, `<org>.slack.com`, `<org>.okta.com`, `<org>.my.salesforce.com` / Salesforce Experience sites, `<org>.sharepoint.com`, `<org>.service-now.com`, `<org>.freshdesk.com` | public spaces/tickets/knowledge bases, misconfigured guest access |
| Cloud storage | `search_dorks` storage section, bucket-name permutations | public buckets (`cloud/*`) |
| Mobile apps | Play Store / App Store developer pages | apps in scope → `mobile/*` |
| Job postings | tech stack, internal tool names | targeting `tech_detect`/`cve_queue` |

## High-yield checks

| Check | Finding when |
|---|---|
| Public Jira/Confluence on `<org>.atlassian.net` (`/wiki/spaces`, `/servicedesk/customer/portals`, `/rest/api/2/search?jql=` anonymously) | internal docs/tickets readable; service-desk signup lets anyone read portal content |
| Salesforce Experience Cloud (`/s/`, `/aura` endpoint) guest user access to objects (`getConfigData`, `getItems` actions) | customer records readable by guests |
| Postman collection with `Authorization` values | live tokens — `secret_validation` |
| Docker image layers | `.env`, private keys, cloud credentials |
| GitHub Actions logs in org's public repos | secrets printed (`technologies/ci_cd_pipelines`) |
| Employee-owned repo with company credentials | in scope only if the program accepts leaked-credential reports; validate and report, never use |

## Proof standard

- Where the asset/secret is, why it belongs to the program (domain, org name, commit email, internal hostname), and what it gives — validated per `secret_validation` or tested per the relevant class skill.

## Anti-patterns

- Collecting personal information about employees (home addresses, family, social profiles). Out of bounds.
- Social engineering, phishing, contacting staff — out of scope for bug bounty unless explicitly allowed.
- Reporting third-party SaaS misconfigurations owned by a vendor rather than the program.
- Reporting "employee email list found".
