---
name: vhost_and_visual_recon
description: Finding hidden virtual hosts behind shared IPs and load balancers, and triaging hundreds of discovered hosts quickly with screenshots, titles and fingerprints
---

# Virtual Host Discovery and Visual Recon

Two steps that turn a big asset list into a short list of things worth testing.

## 1. Virtual host discovery

A single IP or load balancer often serves more sites than DNS shows: staging,
admin, internal tools, old versions. They answer only when the `Host` header
names them.

| Source of candidate names | How |
|---|---|
| Subdomains already known | `subfinder` output, certificate SANs (`asset_discovery`) |
| Naming patterns | `admin`, `internal`, `staging`, `stage`, `dev`, `uat`, `qa`, `test`, `beta`, `api-internal`, `old`, `legacy`, `vpn`, `jenkins`, `grafana`, `kibana` × the org's domains and `<name>.internal`, `<name>.local`, `<name>.corp` |
| Certificates on the IP | `echo | openssl s_client -connect IP:443 2>/dev/null | openssl x509 -noout -text | grep DNS:` |
| JS / responses | hostnames found by `javascript_analysis` |

Fuzz the `Host` header against each IP (and against the main hostname's IP):

```bash
# baseline: what a random Host returns
curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' -H 'Host: nonexistent-zz.target.com' https://IP/
# fuzz, filtering the default response size
ffuf -u https://IP/ -H 'Host: FUZZ.target.com' -w vhosts.txt -mc all -fs <default size> -t 20
# plain-name and internal-suffix variants
ffuf -u https://IP/ -H 'Host: FUZZ' -w internal_names.txt -mc all -fs <default size>
```

| Signal | Meaning |
|---|---|
| Different status/size/title for a name | a configured vhost |
| Vhost reachable on the IP but no public DNS record | hidden host — test it (often less hardened) |
| Same app but different `Host` changes links/redirects | host header handling — see `header_injection` |
| Default vhost shows an internal app (Jenkins, phpMyAdmin) | high-value finding by itself if unauthenticated |

Also try SNI ≠ Host (`curl --resolve` with one name, `-H Host:` another): some
CDNs/proxies route by SNI but authorize by Host.

## 2. Visual triage of many hosts

```bash
httpx -l hosts.txt -title -status-code -tech-detect -web-server -content-length \
      -follow-redirects -screenshot -srd screens/ -json -o httpx.json
```

`httpx -screenshot` uses headless Chrome; view a sample of the PNGs with
`view_image`. Then rank:

| Look for | Why |
|---|---|
| Login pages of internal products (Jenkins, Grafana, Kibana, GitLab, Argo, Airflow, Jupyter, phpMyAdmin, Portainer, Rancher, Kubernetes dashboard) | default/unauth access, known CVEs (`technologies/*`, `ci_cd_pipelines`) |
| Default server pages / directory listings / "Index of /" | forgotten hosts |
| Error pages with stack traces or framework debug pages | `information_disclosure`, framework skills |
| Old-looking UIs, copyright years, old jQuery/Angular | outdated → `version_hunting` |
| Third-party service error pages ("NoSuchBucket", "There isn't a GitHub Pages site here", Heroku "no such app") | `subdomain_takeover` |
| Identical pages on many hosts | dedupe — test once |

Group by `title` + `tech` from `httpx.json` and write the shortlist into notes
(`create_note`) with the reason each host is interesting.

## Proof standard

Discovery is not a finding. Report what the hidden vhost or triaged host exposes:
an unauthenticated admin panel, data, a vulnerable version reproduced, a takeover.
Include the exact `Host`/IP pair needed to reach it.

## Anti-patterns

- Huge vhost wordlists at high rate against shared CDN IPs (you will hit other customers' sites — out of scope).
- Reporting "staging host exists" or screenshots of login pages.
