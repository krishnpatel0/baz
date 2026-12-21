---
name: search-dorks
description: Leak hunting and dorking that pays - code and CI leaks scoped to internal domains and employees, public Postman/collaboration platforms, URL intelligence (urlscan, OTX), the Google/Bing arsenal, cloud buckets; every source with a runnable command
---

# Dorking and leak hunting

Passive recon: these queries go to search engines and third parties, never to the
target. They find what the target leaked elsewhere — code, CI logs, API
collections, documents, buckets, indexed files — and surface it before anything
noisy runs. A dork that returns noise is worse than none: an agent burns turns
triaging it. Run what pays first.

For the full catalogue (several hundred more Google/Bing, code-search, Shodan/Censys/FOFA, Wayback/urlscan and technology-specific queries), `load_skill("dork-library")`.

## What actually pays (disclosed reports)

| Source | Paid examples |
|---|---|
| Code on GitHub: employee repos, configs, tokens | Shopify GitHub token $50,000; Snapchat JFrog Artifactory credentials on GitHub $15,000; Uber vCenter scripts and passwords $1,000; Shopify GitHub login in a mobile app's Podfile $1,500 |
| CI build logs (Travis, CircleCI, GitHub Actions) | employee GitHub tokens in Travis logs $5,000 (Grammarly) and $2,000 (HackerOne); private key in a Travis log $1,000 |
| Leaked internal-domain credentials | Uber Phabricator API access from leaked credentials $40,000 |
| Exposed VCS on a host | public SVN repository $10,000 (Pornhub); `.git` on a file server $1,024 (Dropbox) |
| Public API collections | Postman collection with internal access $500 (MetaMask); public Postman tokens with full API access (several write-ups) |
| Third-party sites | Slack token on StackOverflow $300 (Shipt); TestRail API key $3,375 (HelloSign) |
| Buckets | S3 iOS builds and config $1,500 (Slack); world-readable/writeable S3 $500-$2,000 (Shopify, Uber, Mapbox) |
| Keys in JavaScript | Google/Firebase keys with real abuse $300-$500 |

The lesson from the big ones: search for the company's **internal** names
(internal domains, internal hostnames, employee accounts, product codenames),
not its main domain. The main domain returns open-source noise; an internal
domain like `uberinternal.com` returns almost only real leaks, and they are in scope.

## Order of work (once per apex; never per subdomain)

1. **Identifiers.** Collect what is unique to the target: apex domains, internal
   domains and hostnames (from JavaScript, certificates, CSP headers, error pages,
   email addresses: `*.corp.*`, `*internal*`, `jira.*`, `<brand>.atlassian.net`),
   the brand and product names, GitHub organisations and their public members,
   custom API key prefixes and header names (`X-<Brand>-Key`). Keep them in a note.
2. **Code and CI leaks** (Sourcegraph, GitHub API, trufflehog): highest yield.
3. **API and collaboration platforms** (Postman first).
4. **URL intelligence** (urlscan, OTX): tokens, reset links and internal hosts in URLs.
5. **Search-engine arsenal** (`dork_search`, which keeps the operators).
6. **Buckets.**
7. **Record and verify** every hit (below).

Note every query you ran with its hit count, never run one twice, and stay
passive: nothing here is sent to the target until you verify a hit.

## How to run each source

`dork_search` runs Google-style operator queries with the operators intact (one
query per call, so each dork you ran is on record). Never send a dork to
`web_search`: it ignores `site:`, `inurl:`, `ext:` and the rest. It tries a search
API (when a key is set), then keyless metasearch (`ddgs`), then the Obscura
headless browser in your sandbox (`obscura fetch <results-url> --dump links`); only
if all return nothing does it hand you Bing/DuckDuckGo links for your own browser.
Keyless engines return fewer hits for heavy operator queries: when one comes back
empty, split it or drop one `intext:` term before concluding.
Everything else is a command in the sandbox:

```bash
q(){ python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))' "$1"; }

# Sourcegraph: public code on GitHub/GitLab/Bitbucket, including commit history; no login
sg(){ curl -s -m 90 "https://sourcegraph.com/.api/search/stream?q=$(q "context:global $1 count:200")" \
      | grep -A1 '^event: matches' | grep -o '"repository":"[^"]*"\|"path":"[^"]*"\|"commit":"[^"]*"'; }

# GitHub API: orgs, members, their repos and gists. With $GITHUB_TOKEN (when configured)
# 5,000 requests/hour; without it 60/hour shared by every agent, so spend them carefully.
gh(){ curl -s -m 30 -H 'Accept: application/vnd.github+json' ${GITHUB_TOKEN:+-H "Authorization: Bearer $GITHUB_TOKEN"} "https://api.github.com/$1"; }

# Postman public network (25 results per page; pm QUERY [from])
pm(){ curl -s -m 60 -A 'Mozilla/5.0' -X POST https://www.postman.com/_api/ws/proxy -H 'Content-Type: application/json' \
  -d "{\"service\":\"search\",\"method\":\"POST\",\"path\":\"/search-all\",\"body\":{\"queryIndices\":[\"collaboration.workspace\",\"runtime.collection\",\"runtime.request\"],\"queryText\":\"$1\",\"size\":25,\"from\":${2:-0},\"requestOrigin\":\"srp\",\"mergeEntities\":\"true\",\"nonNestedRequests\":\"true\",\"domain\":\"public\"}}" \
  | jq -r '.data[]?.document | [.entityType, .name, .publisherHandle, .slug // .id] | @tsv'; }

# urlscan.io (public scans) and AlienVault OTX URL history
us(){ curl -s -m 60 "https://urlscan.io/api/v1/search/?q=$(q "$1")&size=1000" | jq -r '.results[].page.url' | sort -u; }
otx(){ for p in 1 2 3 4 5; do curl -s -m 60 "https://otx.alienvault.com/api/v1/indicators/domain/$1/url_list?limit=500&page=$p" | jq -r '.url_list[]?.url'; done | sort -u; }

# Other sites hosted on an IP (virtual hosts; free tier: about 50 lookups a day)
rip(){ curl -s -m 30 "https://api.hackertarget.com/reverseiplookup/?q=$1"; }

# Shodan InternetDB: open ports, CPEs and CVEs per IP, free
idb(){ curl -s -m 20 "https://internetdb.shodan.io/$1"; }
```

Space requests out (a second or two between calls; Sourcegraph and GitHub
rate-limit), and stop a source that starts returning 429.

## 1. Code and CI leaks

### Sourcegraph (the GitHub code search that works without a login)

Search the internal identifiers first, then the domain with a secret shape.
Exclude noisy repositories with `-repo:` and keep going until the results are
yours (hunters often exclude 10-15 repos before the real leak shows).

| Query (`sg '<query>'`) | Finds |
|---|---|
| `"{internal}"` (each internal domain or hostname) | code that talks to internal services: configs, scripts, tokens; almost all in scope |
| `"{domain}" /(password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|auth)\s*[:=]/ patterntype:regexp` | credentials next to the domain |
| `"{domain}" /(AKIA|ASIA)[A-Z0-9]{16}/ patterntype:regexp` | AWS access keys |
| `"{domain}" /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ patterntype:regexp` | private keys |
| `"{domain}" /(jdbc:|mongodb(\+srv)?:\/\/|postgres(ql)?:\/\/|mysql:\/\/|redis:\/\/|amqp:\/\/)/ patterntype:regexp` | connection strings |
| `"{domain}" file:(\.env|\.npmrc|\.pypirc|\.netrc|\.dockercfg|\.git-credentials|credentials|secrets?\.(ya?ml|json)|settings\.py|application\.(ya?ml|properties)|appsettings.*\.json|wp-config\.php|config\.(json|ya?ml|php))$` | config files referencing the target |
| `"{domain}" file:(Podfile|build\.gradle|gradle\.properties|google-services\.json|GoogleService-Info\.plist)$` | mobile build files (the Shopify Podfile pattern) |
| `"{domain}" file:vim_settings\.xml` | IntelliJ settings holding recently pasted secrets ($2,400 in one write-up) |
| `"{domain}" "Authorization: Bearer"` | hard-coded bearer tokens in scripts and tests |
| `"hooks.slack.com/services" "{brand}"` / `"discord.com/api/webhooks" "{brand}"` | live webhooks |
| `"{brand}.jfrog.io"` / `"{brand}.atlassian.net"` / `"{brand}.slack.com"` | tool instances with credentials nearby |
| `repo:^github\.com/ORG/ type:diff select:commit.diff.removed /(password|secret|token|api[_-]?key)/ patterntype:regexp` | secrets removed in a later commit, per organisation or employee (history search needs a `repo:` filter): still in history, often still valid. For a full history sweep use `trufflehog` (below) |

### GitHub organisations and employees

```bash
gh "search/users?q={brand}+type:org"            # the org(s)
gh "orgs/ORG/public_members?per_page=100"        # public members = employees
gh "search/users?q={domain}+in:email"            # accounts using a company email
gh "users/USER/repos?per_page=100&sort=pushed"   # each employee's own repos
gh "users/USER/gists?per_page=100"               # and gists
```

Scan the org and each employee's repositories with full history (verified
secrets only, so the output is short):

```bash
trufflehog github --org=ORG --only-verified --no-update ${GITHUB_TOKEN:+--token=$GITHUB_TOKEN}
trufflehog git https://github.com/USER/REPO --only-verified --no-update
```

Employees' personal repos and forks are where the large payouts came from: a
work config pushed to a personal dotfiles repo, a token in a side project. Only
report what belongs to the target (its domain, its services) and still works.

### CI logs (search with `dork_search`)

| Query | Finds |
|---|---|
| `site:travis-ci.org OR site:app.travis-ci.com "{brand}"` | Travis build logs (most leaks are in the environment-variable step) |
| `site:app.circleci.com "{brand}"` | CircleCI build pages |
| `site:gitlab.com "{domain}" inurl:"/-/jobs/"` | public GitLab CI job logs |
| `site:github.com "{brand}" inurl:"/actions/runs/"` | public GitHub Actions runs of the org's repos |

## 2. API and collaboration platforms

**Postman first**: `pm "{domain}"` (then `pm "{domain}" 25`, `50`, ... while
results keep coming), then `pm "{brand}"` and each internal domain.
Open each workspace or collection in the browser
(`https://www.postman.com/<publisherHandle>/...`) and read the **environments**
and request headers: `currentValue` fields, `Authorization`, `x-api-key`. Most
tokens are expired; one live admin key is a critical.

| Query (`dork_search`) | Finds |
|---|---|
| `site:postman.com OR site:documenter.getpostman.com "{domain}"` | Postman, as indexed by Google |
| `site:app.swaggerhub.com OR site:apiary.io OR site:readme.io OR site:stoplight.io OR site:rapidapi.com "{domain}"` | API definitions with servers, keys, internal routes |
| `site:trello.com "{domain}"` | public boards (credentials in cards and attachments) |
| `site:{brand}.atlassian.net OR site:atlassian.net "{domain}"` | public Jira issues and filters, Confluence pages |
| `site:notion.site OR site:coda.io OR site:gitbook.io "{domain}"` | public wikis |
| `site:docs.google.com inurl:"/d/" "{domain}"` / `site:drive.google.com "{domain}"` | shared documents and sheets |
| `site:airtable.com inurl:shr "{brand}"` / `site:miro.com OR site:figma.com "{brand}"` | shared bases, boards, designs |
| `site:stackoverflow.com OR site:stackexchange.com "{domain}" (key OR token OR password OR secret)` | developers pasting real config |
| `site:pastebin.com OR site:paste.ee OR site:justpaste.it OR site:hastebin.com OR site:dpaste.org OR site:ghostbin.com "{domain}"` | pastes: credentials, internal hosts, dumps |
| `site:jsfiddle.net OR site:codepen.io OR site:codebeautify.org OR site:replit.com OR site:codesandbox.io OR site:glitch.me "{domain}"` | code playgrounds with live keys |
| `site:gist.github.com "{domain}"` | gists |
| `site:npmjs.com OR site:pypi.org OR site:hub.docker.com OR site:huggingface.co "{brand}"` | packages and images to download and scan (`trufflehog docker --image ...`) |
| `site:groups.google.com "{domain}"` | mailing lists with config and internal names |
| `site:box.com/s OR site:dropbox.com/s OR site:onedrive.live.com OR site:sharepoint.com "{domain}"` | shared files |
| `site:scribd.com OR site:slideshare.net OR site:issuu.com "{brand}" (internal OR confidential)` | uploaded internal documents |

## 3. URL intelligence

Third-party scanners and threat feeds store full URLs, including tokens that
should never be shared: password-reset and invite links, signed URLs, API keys
in query strings, internal hostnames.

```bash
us "domain:{domain}" > urlscan.txt; otx {domain} > otx.txt
cat urlscan.txt otx.txt | grep -iE 'token=|reset|invite|verify|confirm|signature=|sig=|key=|apikey|access_token|session|code=|password|secret|X-Amz-' | sort -u
cat urlscan.txt otx.txt | cut -d/ -f3 | sort -u     # hostnames: record new ones
```

A live reset or invite token for someone else's account is a finding (report it,
do not use it). Old ones show the URL patterns to test.

## 4. Search-engine arsenal

Run with `dork_search`. `{domain}` = apex, `{brand}` = company name. If an
operator-heavy query returns nothing, split it into smaller queries (search
engines cap the number of `OR` terms) rather than dropping it.

**Secrets and sensitive files**

| Query | A hit means / next |
|---|---|
| `site:{domain} ext:log \| ext:txt \| ext:conf \| ext:cnf \| ext:ini \| ext:env \| ext:sh \| ext:bak \| ext:backup \| ext:swp \| ext:old \| ext:~ \| ext:git \| ext:svn \| ext:htpasswd \| ext:htaccess \| ext:json` | juicy extensions in one query (TakSec): fetch each |
| `site:{domain} (ext:env OR ext:ini OR ext:cfg OR ext:conf OR ext:cnf OR ext:properties OR ext:toml)` | config files: DB URLs, keys, SMTP, cloud credentials |
| `site:{domain} (ext:sql OR ext:dbf OR ext:mdb OR ext:sqlite OR ext:db OR ext:dump)` | dumps: confirm served now, sample a few rows, never bulk-download |
| `site:{domain} (ext:bak OR ext:old OR ext:backup OR ext:orig OR ext:save OR ext:swp OR ext:tmp OR ext:zip OR ext:tar OR ext:gz OR ext:7z)` | backups: a source archive is a white-box target |
| `site:{domain} (ext:pem OR ext:key OR ext:ppk OR ext:p12 OR ext:pfx OR intext:"BEGIN RSA PRIVATE KEY" OR intext:"BEGIN OPENSSH PRIVATE KEY")` | private keys: identify what the key opens |
| `site:{domain} (intext:"aws_secret_access_key" OR intext:"AKIA" OR intext:"AccountKey=" OR intext:"x-goog-api-key" OR intext:"private_key_id")` | cloud credentials: validate read-only and stop |
| `site:{domain} (intext:"DB_PASSWORD" OR intext:"DATABASE_URL" OR intext:"mongodb+srv://" OR intext:"jdbc:" OR intext:"Password=")` | connection strings: reachability only |
| `site:{domain} (inurl:"/.git/" OR inurl:"/.svn/" OR inurl:"/.hg/" OR intitle:"index of" ".git")` | VCS metadata: `.git/HEAD`, `config`, rebuild with git-dumper ($10,000 SVN pattern) |
| `site:{domain} (inurl:wp-config OR inurl:configuration.php OR inurl:settings.py OR inurl:appsettings.json OR inurl:web.config OR inurl:application.properties OR inurl:application.yml OR inurl:.npmrc OR inurl:docker-compose)` | framework configs by name |
| `site:{domain} ext:log (intext:password OR intext:token OR intext:secret OR intext:session OR intext:Authorization)` | logs with credentials or sessions |
| `site:{domain} (ext:xls OR ext:xlsx OR ext:csv) (intext:email OR intext:password OR intext:phone OR intext:ssn OR intext:salary)` | personal data: field types and row counts only |
| `site:{domain} ext:json (intext:"client_secret" OR intext:"private_key" OR intext:"api_key" OR intext:"access_token")` | JSON secrets |
| `site:{domain} intitle:"index of" ("backup" OR "db" OR "dump" OR "private" OR ".env" OR "id_rsa" OR "config" OR "credentials")` | sensitive listings |
| `site:{domain} (ext:pdf OR ext:doc OR ext:docx OR ext:ppt OR ext:pptx OR ext:xls OR ext:xlsx) ("confidential" OR "internal use only" OR "not for public release" OR "do not distribute" OR "password")` | internal documents (also read author metadata) |

**Storage**

| Query | A hit means / next |
|---|---|
| `site:s3.amazonaws.com OR site:s3-external-1.amazonaws.com OR site:s3.dualstack.us-east-1.amazonaws.com "{domain}"` (and `"{brand}"`) | S3 objects: test listing, confirm ownership |
| `site:storage.googleapis.com OR site:googleapis.com "{domain}"` | GCS |
| `site:blob.core.windows.net "{domain}"` / `site:dev.azure.com "{domain}"` | Azure blobs (`?restype=container&comp=list`), Azure DevOps repos |
| `site:digitaloceanspaces.com OR site:r2.dev OR site:backblazeb2.com OR site:wasabisys.com "{brand}"` | other object stores |
| `site:firebaseio.com OR site:firebaseapp.com OR site:web.app "{brand}"` | Firebase: `GET /.json`, rules (`firebase` skill) |
| `site:jfrog.io "{domain}"` | Artifactory instances ($15,000 pattern): anonymous repos, credentials |
| `"blob.core.windows.net" "sig=" "{brand}"` | Azure SAS URLs left in pages and docs: check `sp`/`se`/`srt` permissions and expiry |
| `site:files.slack.com "{brand}"` | public Slack file links (paid pattern): confirm unauthenticated access |

**Panels and consoles**

| Query | A hit means / next |
|---|---|
| `site:{domain} (inurl:admin OR inurl:administrator OR inurl:dashboard OR inurl:cpanel OR inurl:portal OR inurl:manage OR inurl:backoffice)` | admin interfaces: check the auth boundary |
| `site:{domain} (intitle:"Grafana" OR intitle:"Kibana" OR intitle:"Jenkins" OR intitle:"Prometheus Time Series" OR intitle:"SonarQube" OR intitle:"Portainer" OR intitle:"Argo CD" OR intitle:"Airflow" OR intitle:"RabbitMQ Management" OR intitle:"Jupyter")` | ops dashboards: anonymous access is a finding |
| `site:{domain} (inurl:phpmyadmin OR inurl:adminer OR inurl:pgadmin OR inurl:mongo-express OR inurl:redis-commander)` | database consoles |
| `site:{domain} (inurl:"/actuator" OR inurl:"/heapdump" OR inurl:"/jolokia" OR intext:"activeProfiles")` | Spring actuators: `/actuator/env`, `/heapdump` |
| `site:{domain} (inurl:"/_debugbar" OR inurl:"/__debug__" OR inurl:"/debug/pprof" OR inurl:"/telescope" OR inurl:"/horizon" OR inurl:"/_profiler" OR inurl:"/_ignition" OR inurl:"/server-status" OR inurl:phpinfo OR inurl:elmah.axd OR inurl:trace.axd)` | debug and profiler endpoints |
| `site:{domain} (inurl:apidocs OR inurl:api-docs OR inurl:swagger OR inurl:api-explorer OR inurl:redoc OR inurl:openapi OR intitle:"Swagger UI" OR inurl:graphiql OR inurl:altair OR inurl:graphql)` | API docs and GraphQL consoles: pull the schema |
| `site:{domain} (inurl:"/manager/html" OR inurl:"/jmx-console" OR inurl:"/web-console" OR inurl:"/solr" OR inurl:"/_cat/indices" OR inurl:"/console/login")` | app-server consoles |
| `site:{domain} (inurl:/content/usergenerated OR inurl:/content/dam OR inurl:/jcr:content OR inurl:/libs/granite OR inurl:/etc/clientlibs OR inurl:/bin/wcm OR inurl:/crx/de)` | Adobe Experience Manager: known AEM bypasses (`aem` paths) |
| `site:{domain} (inurl:"/wp-admin" OR inurl:"/wp-login.php" OR inurl:"/xmlrpc.php" OR inurl:"/wp-json/wp/v2/users")` | WordPress (`wordpress` skill) |
| `site:{domain} inurl:login \| inurl:signin \| intitle:login \| intitle:signin \| inurl:secure` | login surfaces |
| `site:{domain} (inurl:/public/question/ OR inurl:/public/dashboard/)` | Metabase public links: read what data they expose |
| `site:{domain} inurl:/metrics intext:"# HELP"` | Prometheus exporters: internal hostnames and labels |

**Surface and parameters**

| Query | A hit means / next |
|---|---|
| `site:{domain} -www -shop -share -ir -mfa` (extend the exclusions as you go) | forgotten subdomains and pages: record and probe |
| `site:*.{domain} -site:www.{domain}` | indexed subdomains |
| `site:{domain} ext:php inurl:?` / `site:{domain} (ext:asp OR ext:aspx OR ext:jsp OR ext:cfm OR ext:do OR ext:action) inurl:?` | dynamic pages with parameters |
| `site:{domain} inurl:api \| inurl:/rest \| inurl:/v1 \| inurl:/v2 \| inurl:/v3` | API routes |
| `site:{domain} inurl:url= \| inurl:return= \| inurl:next= \| inurl:redirect= \| inurl:redir= \| inurl:ret= \| inurl:r2= \| inurl:page= inurl:&` | open redirect |
| `site:{domain} inurl:http \| inurl:url= \| inurl:path= \| inurl:dest= \| inurl:html= \| inurl:data= \| inurl:domain= \| inurl:page= inurl:&` | SSRF |
| `site:{domain} inurl:include \| inurl:dir \| inurl:detail= \| inurl:file= \| inurl:folder= \| inurl:inc= \| inurl:locate= \| inurl:doc= \| inurl:conf= inurl:&` | LFI |
| `site:{domain} inurl:id= \| inurl:pid= \| inurl:category= \| inurl:cat= \| inurl:action= \| inurl:sid= \| inurl:dir= inurl:&` | SQL injection and IDOR |
| `site:{domain} inurl:q= \| inurl:s= \| inurl:search= \| inurl:query= \| inurl:keyword= \| inurl:lang= inurl:&` | reflected XSS |
| `site:{domain} inurl:cmd \| inurl:exec= \| inurl:query= \| inurl:code= \| inurl:do= \| inurl:run= \| inurl:read= \| inurl:ping= inurl:&` | command injection |
| `site:{domain} inurl:email= \| inurl:phone= \| inurl:name= \| inurl:user= inurl:&` | personal data in URLs (leaks via Referer and logs) |
| `site:{domain} intext:"choose file" \| intext:"select file" \| intext:"upload PDF"` | upload forms |
| `site:{domain} (inurl:oauth OR inurl:authorize OR inurl:saml OR inurl:sso OR inurl:reset OR inurl:forgot OR inurl:register OR inurl:signup OR inurl:invite)` | auth and recovery flows |
| `site:{domain} (inurl:"callback=" OR inurl:"jsonp=" OR inurl:"cb=")` | JSONP |
| `site:{domain} inurl:test \| inurl:env \| inurl:dev \| inurl:staging \| inurl:sandbox \| inurl:debug \| inurl:temp \| inurl:internal \| inurl:demo` | pre-production: weaker controls, test accounts |
| `site:{domain} (ext:action OR ext:do OR ext:cgi OR inurl:"/cgi-bin/" OR ext:asmx OR ext:svc OR inurl:"/_layouts/")` | legacy handlers: version-match known RCEs |

**Errors and disclosure**

| Query | A hit means / next |
|---|---|
| `site:{domain} inurl:"error" \| intitle:"exception" \| intitle:"failure" \| intitle:"server at" \| "database error" \| "SQL syntax" \| "undefined index" \| "unhandled exception" \| "stack trace"` | errors in one query |
| `site:{domain} ("You have an error in your SQL syntax" OR "Warning: mysql_" OR "ORA-01756" OR "SQLSTATE[" OR "PG::SyntaxError" OR "Unclosed quotation mark")` | SQL errors: that parameter is the first SQLi candidate |
| `site:{domain} ("DEBUG = True" OR "Whoops! There was an error" OR "RuntimeError at /" OR "Symfony Exception" OR "Werkzeug Debugger" OR "Action Controller: Exception caught")` | debug mode: environment and secrets; Werkzeug console is RCE |
| `site:{domain} ("Traceback (most recent call last)" OR "Whitelabel Error Page" OR "Server Error in '/' Application" OR "at java.lang")` | stack traces: framework, versions, paths |
| `site:openbugbounty.org inurl:reports intext:"{domain}"` | XSS and redirects already found by others: check whether they are fixed |
| `site:{domain} inurl:token= (inurl:reset OR inurl:verify OR inurl:confirm OR inurl:invite_code=)` | reset, confirm and invite links indexed by Google (paid pattern): test whether still valid, report, never use |
| `site:{domain} ext:map intext:sourcesContent` | source maps with original source: download, mine for secrets and routes |
| `site:{domain} ext:har intext:"Authorization"` | HAR files with live tokens: validate once, stop |
| `site:{domain} (ext:tfstate OR ext:tfvars)` | Terraform state and variables: resource IDs and keys, stop at proof |

**Advanced chained (low noise; more in `dork-library` sections 1 and 6)**

| Query | A hit means / next |
|---|---|
| `site:{domain} inurl:"X-Amz-Signature=" OR inurl:"GoogleAccessId=" OR inurl:"sv=" inurl:"sig="` | signed storage URLs indexed: check expiry and permissions (`sp=`), stop |
| `site:{domain} inurl:"code=" inurl:"state=" inurl:callback -inurl:error` | OAuth callbacks with codes in the index: report only if still redeemable |
| `site:{domain} ext:env intext:"APP_ENV=production" intext:"DB_HOST=" -intext:"your_" -intext:"example"` | real production env file: validate reachability only, stop |
| `site:{domain} intext:"Werkzeug Debugger" OR intext:"You're seeing this error because you have DEBUG = True"` | live debug console or page: report, never use the console |
| `site:{domain} inurl:/actuator/env OR inurl:/actuator/heapdump OR inurl:/actuator/configprops` | Spring Actuator: read property names, never download a heap dump |
| `site:notion.site OR site:airtable.com/shr OR site:app.box.com/s "{brand}" internal` | SaaS share links of the target: read the first screen, stop |
| `site:{domain} ext:map intext:"sourcesContent" intext:"apiKey" OR intext:"secret"` | source maps embedding secrets: download once, grep |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.(sql\|bak\|zip\|env\|pem)$&filter=statuscode:200` | archived backups and keys that once returned 200: check live copy |

**Exposure by IP**: `rip <IP>` for each origin IP (not a CDN) lists the other
sites it hosts (virtual hosts: confirm ownership before testing them).
`idb <IP>` for every resolved IP that is not a CDN: open
ports and known CVEs from Shodan, with no key. With a Shodan or Censys key the
strongest scoped queries are `ssl.cert.subject.cn:"{domain}"`, `ssl:"{brand}"`,
`org:"<Company>"`, `http.favicon.hash:<hash of the target favicon>` (finds
origin servers behind the CDN) and `http.title:"<login page title>"`.

## 5. Cloud buckets

Generate the names below for the brand (and the apex without its TLD), then
probe each provider at a low rate and keep only the ones that exist:

```
{brand}-assets     {brand}-backup     {brand}-backups    {brand}-dev
{brand}-staging    {brand}-prod       {brand}-production {brand}-uploads
{brand}-static     {brand}-media      {brand}-data       {brand}-logs
{brand}-documents  {brand}-files      {brand}-images     {brand}-public
{brand}-private    {brand}-internal   {brand}-test       {brand}-qa
{brand}-builds     {brand}-artifacts  {brand}-ios        {brand}-android
backup-{brand}     assets-{brand}     static-{brand}     {brand}
```

```bash
for n in $(cat names.txt); do
  for u in "https://$n.s3.amazonaws.com/?list-type=2" "https://storage.googleapis.com/$n" \
           "https://$n.blob.core.windows.net/?comp=list"; do
    printf '%s %s\n' "$(curl -s -o /tmp/b -w '%{http_code}' -m 8 "$u")" "$u"; head -c 200 /tmp/b; echo
  done; sleep 0.3
done
```

`NoSuchBucket` / `404` / DNS failure: does not exist. `AccessDenied` / `403`:
exists, closed (try object paths seen in HTML, JavaScript and mobile apps).
`ListBucketResult` / `200` with keys: publicly listable. A bucket that denies
listing but serves a known key is also a finding (unauthenticated object read).
Test write only with a harmless marker file where the program allows it.

## Recording and verifying

Record every hit worth checking as a lead note:
`create_note(category="findings", tags=["lead", "dork", <host>], title="lead: <what it is>", content="<source>: <query>: <url>")`.
Then verify each:

1. **Is it the target's?** Its domain, its services, its employees, its data.
2. **Is it live?** A file still served, a token that still authenticates
   (one read-only call: `secret_validation`), a bucket that still lists.
3. **What does it give?** The real impact, sampled minimally (at most a few
   records), never bulk-downloaded, never used beyond proving access.

Close each by adding the tag `closed` to its note with `update_note` (confirmed or dismissed, with what you checked).
A confirmed secret goes to `secret_validation` and then to a report.

## Discipline

1. **Dorks are recon, not testing.** Nothing here touches the target until you
   verify a hit, and then only to confirm it.
2. **Scope check before follow-up.** A hit on `staging.{domain}` is in scope if
   `{domain}` is; a third party's asset is not, however interesting. On a bug
   bounty program, respect `/workspace/program/exclusions.txt`.
3. **No repetition.** Each query once per apex per scan; record what ran.
4. **Never use a leaked credential beyond proving it works**, never access real
   users' data beyond a minimal sample, never keep or reuse what you found.

## Triage reality

- A dork result is a lead. What gets paid is the vulnerability it gives: a working
  credential with its access, exposed personal data, an unauthenticated function,
  a takeover. Indexed public pages and expired tokens are not findings.
- Third-party leaks (an employee's personal repo, a public Postman workspace) are
  accepted when the secret is the target's and still works; programs often list
  "leaked credentials on third-party sites" separately, so read the policy.
