---
name: aspnet
description: ASP.NET / IIS targets — ViewState and machineKey deserialization, Telerik UI and other known RCE components, IIS short-name and path quirks, trace/elmah/debug exposure, request validation bypasses and Blazor/SignalR surfaces
---

# ASP.NET and IIS

## Fingerprint

`X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Powered-By: ASP.NET`, `Server: Microsoft-IIS/x`,
`ASP.NET_SessionId` / `.AspNetCore.*` cookies, `__VIEWSTATE`/`__EVENTVALIDATION`
hidden fields (WebForms), `.aspx`/`.ashx`/`.asmx`/`.axd` extensions,
`/_blazor`, `/_framework/blazor.web.js`, SignalR `/hub/negotiate`.

## High-value checks

| Probe | Vulnerable signal | Next |
|---|---|---|
| `__VIEWSTATE` without MAC: decode (base64 → `LosFormatter`) and check `__VIEWSTATEGENERATOR`; tamper one byte | page accepts modified ViewState (no "Validation of viewstate MAC failed") | unsigned ViewState → deserialization RCE with `ysoserial.net -p ViewState` (only with permission) |
| machineKey leaked (`web.config` via traversal/backup, public repo, known default keys list from Blacklist3r) | `badsecrets`/Blacklist3r identifies the key from a ViewState sample | signed ViewState forgery → RCE; also forge FormsAuth cookies |
| `/Telerik.Web.UI.WebResource.axd?type=rau` | `{ "message" : "RadAsyncUpload handler is registered successfully..." }` | Telerik CVE-2017-11317/-11357, CVE-2019-18935 (deserialization RCE) — confirm version from `Telerik.Web.UI.WebResource.axd` responses / DLL version; exploit only with permission |
| `/Telerik.Web.UI.DialogHandler.aspx` | dialog handler reachable | CVE-2017-9248 crypto weakness |
| `/trace.axd`, `/elmah.axd`, `/errorlog.axd` | request traces/errors with cookies, headers, form data | session hijack, `information_disclosure` |
| Detailed errors: invalid `__VIEWSTATE`, `?aspxerrorpath=`, `/a.aspx~`, malformed paths | YSOD with stack trace, versions, source lines | versions → `cve_queue` |
| IIS short-name (8.3) enumeration: `GET /*~1*/a.aspx` (or `OPTIONS`) returns different status for existing prefixes | discovers hidden files/dirs (`BACKUP~1.ZIP`) | then guess full names with `ffuf` |
| `web.config` exposure via traversal (`/download.ashx?f=../web.config`), backup names (`web.config.bak`, `web.config.old`, `Web.config~`) | connection strings, machineKey, API keys | `secret_validation`, ViewState |
| Path quirks: `/admin.aspx/`, `/(S(x))/admin.aspx` cookieless session tokens, `/admin%20`, `;.aspx`, case | auth rules/URL authorization bypassed | `proxy_path_confusion` |
| Request validation (`<script>` blocked with "A potentially dangerous Request.Form value") | bypass with `<%tag`, full-width `＜script＞` normalised by the app, or encodings decoded after validation | `xss` |
| `.asmx` / WCF `?wsdl`, `/_vti_bin/`, `/api/` with `?$filter=` (OData) | SOAP methods without auth; OData filter injection | `query_language_injection` |
| `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter`, `Json.NET` with `TypeNameHandling` ≠ None (`"$type"` in JSON) | deserialization | `insecure_deserialization` (`ysoserial.net` gadgets) |
| Blazor Server / SignalR | invoke hub methods as low-priv; JS interop trust | `protocols/websocket` |
| Exchange/SharePoint/ADFS on the same estate | product-specific n-days | `exploitation/product_exploits`, `version_1day` |
| ASP.NET Core: `/appsettings.json`, `/appsettings.Development.json`, `/appsettings.Production.json`, `/web.config` on Kestrel behind IIS | connection strings, JWT signing keys, API keys | `secret_validation`; a JWT key forges any user (`authentication_jwt`) |
| ASP.NET Core: `ASPNETCORE_ENVIRONMENT=Development` signs: developer exception page with source, `/swagger`, `/_framework/` debug symbols | full stack trace and routes | routes into `hidden_surface`, versions into `cve_queue` |
| ASP.NET Core Identity / Data Protection: `.AspNetCore.Cookies` with keys from a leaked key ring or default persisted keys | forged auth cookie | proof with your own account first |
| `[Authorize]` missing on one action of a controller, or `[AllowAnonymous]` inherited; minimal APIs without `RequireAuthorization()` | unauthenticated access to one route | `broken_function_level_authorization` |

Tools: `badsecrets` (installed) checks ViewState/cookies/JWTs against known
keys: `badsecrets -u https://H/page.aspx` fetches a page and checks every
secret it carries, or `badsecrets "<__VIEWSTATE value>" "<__VIEWSTATEGENERATOR>"`;
`ysoserial.net` is Windows/.NET (generate payloads off-target only if the
program permits RCE proof); IIS 8.3 short names with `shortscan https://H/`
(then expand the prefixes with `hidden_surface` words), or `nuclei -tags iis`.

## Real-world patterns

`search_disclosed_reports(query="viewstate")`, `query="telerik"`, `query="iis short name"`, `query="elmah"`:
many critical RCEs on government and enterprise programs are Telerik/ViewState chains.

## Proof standard

- ViewState/machineKey: show MAC is disabled or the key is known (badsecrets output on a ViewState from the target), then — if permitted — a harmless marker execution (DNS callback via `interactsh`, not a shell).
- Telerik: handler response + version evidence + (permitted) callback.
- Exposure: the URL and a redacted excerpt with the sensitive value class.

## Anti-patterns

- Reporting version headers or the YSOD alone.
- IIS short-name disclosure filed without any sensitive file found through it — often informative.
- Running ysoserial gadgets that spawn shells on production; use DNS/HTTP callbacks.
