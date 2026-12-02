---
name: parameter_discovery
description: Finding hidden, debug and undocumented parameters and exploiting parameter parsing — arjun/x8 brute force, mining params from JS/archives/responses, HTTP parameter pollution and JSON/form confusion
---

# Parameter Discovery and Parameter Pollution

An endpoint's attack surface is its parameters. Apps accept far more than the UI
sends: debug switches, legacy names, admin-only fields, framework magic
parameters. Find them before deciding an endpoint is boring, then test how the
server parses duplicates and types.

## Where hidden parameters come from

| Source | How |
|---|---|
| JS bundles | object keys in request bodies and query builders — see `javascript_analysis` |
| Archives | `gau target.com | grep '?' | unfurl keys` (or a Python `urllib.parse` one-liner) — old URLs carry retired parameters |
| Responses | JSON keys in GET responses are often accepted on PUT/POST (`mass_assignment`); hidden form inputs; `data-*` attributes |
| API docs | OpenAPI/Swagger, GraphQL schema, Postman collections (`custom/api_spec_testing`) |
| Errors | validation errors that list allowed fields ("unknown field X, expected one of …") |
| Framework conventions | see the table below |
| Brute force | `arjun` and `x8` with good wordlists |

## Brute force

```bash
# query, form and JSON bodies; arjun groups parameters per request and diffs responses
arjun -u 'https://target.com/api/items' -m GET -oJ arjun_get.json
arjun -u 'https://target.com/api/items' -m JSON --headers 'Cookie: session=A' -oJ arjun_json.json
# x8 is faster and better at reflected/behavioural diffs
x8 -u 'https://target.com/search?q=1' -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt
```

Add names harvested from JS and archives to the wordlist for that host — target-
specific names find more than generic lists. Run with your authenticated cookie;
many parameters only matter after login.

## High-value parameter names and their signal

| Parameter (and variants) | Try | Vulnerable signal |
|---|---|---|
| `debug`, `test`, `dev`, `verbose`, `trace`, `_debug`, `XDEBUG_SESSION_START`, `debug_mode` | `=1`, `=true` | stack traces, SQL, config, timing, extra fields (`information_disclosure`) |
| `admin`, `is_admin`, `role`, `isStaff`, `access_level`, `permissions` | `=1`, `=admin` | privileged response (`mass_assignment`) |
| `user_id`, `account_id`, `uid`, `owner`, `org_id`, `tenant` added to requests that don't send them | other user's id | acts on the other user's object (`idor`) |
| `callback`, `jsonp`, `cb` | `=alert` | JSONP — cross-origin data read if authenticated |
| `redirect`, `next`, `url`, `return_to`, `continue` | external URL | `open_redirect`, `ssrf` |
| `template`, `view`, `layout`, `page`, `file`, `include` | `../`, template syntax | `path_traversal_lfi_rfi`, `ssti` |
| `format`, `_format`, `output`, `type`, `ext` | `=xml`, `=json`, `=csv`, `.json` suffix | different serializer → XXE, data leak, CSV injection |
| `fields`, `select`, `expand`, `include`, `embed`, `populate` | `=password,email,*` | hidden fields returned (`orm_leak`) |
| `limit`, `per_page`, `page_size` | `=100000` | full dataset dump; DoS only with permission |
| `lang`, `locale` | `../`, template payloads | file inclusion, SSTI |
| `_method`, `X-HTTP-Method-Override` | `PUT`, `DELETE` | verb tampering past ACLs |

## HTTP parameter pollution (HPP)

Different layers pick different copies of a duplicated parameter:

| Server / framework | `a=1&a=2` becomes |
|---|---|
| PHP, Apache | last (`2`) |
| ASP.NET / IIS | both, comma-joined (`1,2`) |
| Express (`qs`) / Rails / Python `parse_qs` lists | array `['1','2']` |
| Flask `request.args.get`, Django `QueryDict.get` | first / last respectively (check) |
| Go `url.Query().Get` | first |

| Probe | Vulnerable signal |
|---|---|
| WAF/validator and app disagree: `amount=1&amount=1000`, `to=me&to=victim` | validation passed on one copy, action used the other |
| Server-side request building (app forwards params to an internal API): inject `%26admin%3Dtrue` or `&id=victim` encoded into a value | internal call receives the extra parameter (server-side parameter pollution) |
| Path-based internal APIs: `name=foo%2F..%2Fadmin`, `#`, `?` encoded inside a value | internal route changed |
| Array/object forms: `id[]=1&id[]=2`, `user[role]=admin`, JSON `{"id":[1,2]}` | type confusion (`type_juggling`), batch access (`idor`) |
| Semicolon separators: `a=1;b=2` (some proxies/Tomcat) | parameters split differently by different layers |
| Content-type switching: same params as form, JSON, multipart, XML | different validation per parser (XXE via XML, bypass via JSON) |

Reference: `search_payload_reference(query="parameter pollution", topic="parameter_pollution")`
and `query="hidden parameters"` with `topic="hidden_parameters"`.

## Real-world patterns

`search_disclosed_reports(query="parameter pollution")`, `query="hidden parameter"`, `query="debug parameter"`:

- Twitter Digits #114169 — host validation bypassed with HPP.
- HackerOne #105953, #298265 — parameter pollution in sharing buttons and iframe URLs.
- IBM #2090964, Mail.ru #888694 — reflected XSS through a hidden/debug parameter.

## Proof standard

A discovered parameter is a lead. Report what it does: the privileged field set,
the other user's data returned, the debug output with secrets, the XSS that fires.
Show the request without the parameter (baseline) and with it.

## Anti-patterns

- Reporting "arjun found parameter `x`" with no behaviour change worth anything.
- HPP where both copies hit the same parser and nothing differs.
- Unbounded `limit=` dumps of real user data — prove with a modest increase and count, not by downloading everything.
