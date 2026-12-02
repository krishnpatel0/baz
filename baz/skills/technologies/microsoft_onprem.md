---
name: microsoft_onprem
description: Internet-facing Microsoft on-prem products — Exchange (OWA/EWS/Autodiscover/ECP), SharePoint, ADFS, Skype/Lync, RD Web/Gateway — version fingerprinting, known pre-auth chains, NTLM info leaks and auth surface testing
---

# Microsoft On-Prem (Exchange, SharePoint, ADFS, RDWeb)

Large enterprises in scope on HackerOne/Bugcrowd still expose Exchange,
SharePoint and ADFS. These have had repeated **pre-auth** critical chains, so
the winning move is exact build fingerprinting followed by a careful, minimal
reproduction of the matching CVE.

## Fingerprint

| Product | Paths | Version source |
|---|---|---|
| Exchange | `/owa/`, `/ecp/`, `/ews/exchange.asmx`, `/autodiscover/autodiscover.xml`, `/mapi/`, `/Microsoft-Server-ActiveSync`, `/rpc/` | `X-OWA-Version` header; `/owa/auth/<build>/themes/...` asset paths; `/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application` contains the build; map build → CU/SU with Microsoft's build table |
| SharePoint | `/_layouts/15/`, `/_vti_bin/`, `/_api/web`, `/_vti_pvt/service.cnf` | `MicrosoftSharePointTeamServices` header (e.g. `16.0.0.10337`) |
| ADFS | `/adfs/ls/`, `/adfs/services/trust/mex`, `/FederationMetadata/2007-06/FederationMetadata.xml` | metadata, page assets |
| Skype/Lync | `/dialin`, `/meet`, `/lyncdiscover`, `/WebTicket/WebTicketService.svc` | headers |
| RD Web / Gateway | `/RDWeb/`, `/RDWeb/Pages/en-US/login.aspx`, `/rpc/rpcproxy.dll` | page version strings |

`nuclei -tags exchange,sharepoint,adfs,microsoft -severity medium,high,critical`
gives a first pass; verify every hit by hand.

## High-value checks

| Check | Vulnerable signal | Notes |
|---|---|---|
| NTLM info disclosure: request `/ews/`, `/autodiscover/`, `/rpc/` with `Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==` | `WWW-Authenticate: NTLM <challenge>` decoding to internal AD domain, hostname, DNS forest | low alone; feeds everything else (`nmap --script http-ntlm-info`) |
| ProxyLogon (CVE-2021-26855, pre-auth SSRF) | `X-BEResource`/`X-AnonResource-Backend` cookie routing to `localhost~1942062522` returns backend responses | builds before March 2021 SU |
| ProxyShell (CVE-2021-34473/34523/31207) | `/autodiscover/autodiscover.json?@evil.com/mapi/nspi/?&Email=autodiscover/autodiscover.json%3f@evil.com` returns 200 from the backend | pre-auth SSRF to backend as SYSTEM; prove with the SSRF response only |
| ProxyNotShell (CVE-2022-41040/41082) | same SSRF shape, requires a low-priv mailbox | authenticated |
| OWASSRF (CVE-2022-41080) | `/owa/mastermailbox/powershell` routing | |
| Exchange user enumeration / password spray surface | timing differences on `/owa/auth.owa`, `/autodiscover` | do **not** spray; report enumeration only if the program accepts it |
| SharePoint ToolShell family (CVE-2025-53770/53771) and earlier (CVE-2023-29357 auth bypass + CVE-2023-24955, CVE-2019-0604) | `/_layouts/15/ToolPane.aspx?DisplayMode=Edit` with crafted `Referer: /_layouts/SignOut.aspx` responds without auth; version range match | prove with a non-destructive request/response only |
| SharePoint anonymous `_api`: `/_api/web/siteusers`, `/_api/web/lists`, `/_vti_bin/spsdisco.aspx`, `/_layouts/15/viewlsts.aspx` | anonymous data listing | information disclosure / misconfiguration |
| SharePoint search / People pickers anonymously reachable | employee directory leakage | |
| ADFS: `/adfs/ls/idpinitiatedsignon.aspx` enabled, `/adfs/services/trust/2005/usernamemixed` reachable | spray-able endpoint (no spraying); IdP-initiated sign-on lists relying parties | low/info usually |
| RDWeb `/RDWeb/Pages/en-US/login.aspx` | user enumeration via timing | info |

For the build-to-CVE mapping use `cve_queue` after `tech_detect`, and fetch the
advisory details with `web_search`. See `exploitation/version_1day` for the
range-check discipline (backported Security Updates change the build number).

## Real-world patterns

`search_disclosed_reports(query="exchange proxyshell")`, `query="sharepoint"`, `query="owa"`.
Shopify #341876 (SSRF reaching Exchange infrastructure) shows the impact framing.

## Proof standard

- Exact build number with its source, the CVE it falls in, and a **single non-destructive** request/response demonstrating the pre-auth primitive (backend response through the SSRF, auth-bypassed page). No mailbox access, no web shells, no PowerShell execution unless the program explicitly permits.

## Anti-patterns

- Version-only reports ("Exchange 2016 CU19 is vulnerable") without reproducing the primitive.
- Password spraying OWA/ADFS — almost always out of scope and harmful (lockouts).
- Reporting NTLM domain disclosure as medium/high.
