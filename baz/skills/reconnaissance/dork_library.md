---
name: dork-library
description: Large deduplicated dork library by engine and category - Google/Bing operators, GitHub/GitLab/Sourcegraph code-search secret patterns, Shodan/Censys/FOFA product and certificate queries, Wayback/urlscan URL patterns, technology-specific surface; each query templated for a target apex or brand
---

# Dork library

Passive recon queries, templated for one target. Placeholders: `{domain}` = apex
(`example.com`), `{brand}` = company or product name, `{org}` = the organisation
name in the certificate or whois (`Example Inc`), `{scope}` = a code-search scope
(`org:{brand}` on GitHub, `"{domain}"` as a string, `user:<employee>`, or
`repo:`/`context:global` on Sourcegraph). `search_dorks.md` holds the order of
work, the runnable `sg`/`gh`/`pm`/`us` commands and the verification rules; this
file is the catalogue. Read the target's stack first and run only the
categories that match it.

How to use:

- Run Google/Bing queries with `dork_search` (never `web_search`, which ignores operators), one per call, and record each with its hit count. If a long `OR` group returns nothing, split it into two or three smaller queries (engines cap `OR` terms) rather than dropping it. `filetype:` and `ext:` are interchangeable.
- Replace `{domain}` with the apex first, then with each internal domain you have found. A query that returns open-source noise needs a tighter string (an internal hostname, a product codename), not more terms.
- Every hit is a lead: open it, confirm it is the target's, confirm it is still live, then sample minimally (a few rows, one read-only call). Never bulk-download, never use a credential beyond proving it works.
- Stay passive: nothing here touches the target until you verify a hit. Do not run Shodan's on-demand scan. Do not query a target's hosts with a dork's follow-up path unless it is in scope.
- Inside a table cell `\|` is a literal `|` (regex alternation or FOFA `||`): type it without the backslash.
- The `Next` column is the one short action for a hit; "stop" means validate and report, do not go further.

## 1. Google / Bing

### Secrets and config files

| Query | Finds | Next |
|---|---|---|
| `site:{domain} ext:env intext:DB_PASSWORD` | Laravel/Node `.env` with DB password | validate reachability only, stop |
| `site:{domain} ext:env intext:APP_KEY` | Laravel app key (decrypt/RCE chain) | record key, stop |
| `site:{domain} ext:env intext:AWS_ACCESS_KEY_ID` | cloud keys in env files | validate with sts get-caller-identity, stop |
| `site:{domain} ext:yml intext:password inurl:database` | Rails/Symfony `database.yml` | confirm served now, stop |
| `site:{domain} inurl:config/secrets.yml` | Rails secrets | record secret_key_base, stop |
| `site:{domain} inurl:local_settings.py` | Django local overrides with DB creds | confirm, stop |
| `site:{domain} inurl:parameters.yml intext:secret` | Symfony parameters | record, stop |
| `site:{domain} inurl:wp-config.php.bak` | WordPress config backup (served as text) | confirm DB creds present, stop |
| `site:{domain} inurl:wp-config.php.old OR inurl:wp-config.php~ OR inurl:wp-config.txt` | WP config variants | same |
| `site:{domain} inurl:.env.bak OR inurl:.env.old OR inurl:.env.local OR inurl:.env.production` | env variants | fetch, stop |
| `site:{domain} inurl:config.php.bak OR inurl:config.inc.php OR inurl:configuration.php-dist` | PHP config backups | fetch, stop |
| `site:{domain} inurl:.htpasswd` | password hashes | confirm, stop |
| `site:{domain} ext:properties intext:password` | Java properties | confirm, stop |
| `site:{domain} ext:properties intext:aws.secret` | AWS secret in Java props | validate, stop |
| `site:{domain} ext:json intext:refresh_token` | OAuth refresh tokens | validate once, stop |
| `site:{domain} ext:json intext:"client_secret" intext:"redirect_uris"` | OAuth client file (Google `client_secret.json`) | record, stop |
| `site:{domain} ext:xml intext:"<password>"` | XML configs with passwords (Tomcat users, Maven settings) | confirm, stop |
| `site:{domain} inurl:settings.xml intext:"<server>" intext:password` | Maven `settings.xml` repo creds | validate, stop |
| `site:{domain} inurl:tomcat-users.xml` | Tomcat manager credentials | confirm, stop |
| `site:{domain} inurl:.pypirc intext:password` | PyPI upload credentials | confirm, stop |
| `site:{domain} inurl:.dockercfg OR inurl:.docker/config.json` | registry credentials | confirm, stop |
| `site:{domain} inurl:.git-credentials` | stored git creds | confirm, stop |
| `site:{domain} inurl:.netrc intext:password` | netrc creds | confirm, stop |
| `site:{domain} inurl:credentials intext:aws_access_key_id` | `~/.aws/credentials` copied to webroot | validate, stop |
| `site:{domain} inurl:id_rsa OR inurl:id_dsa OR inurl:id_ed25519` | SSH private keys | identify what it opens, stop |
| `site:{domain} intext:"BEGIN PGP PRIVATE KEY BLOCK"` | PGP private key | record, stop |
| `site:{domain} ext:ovpn intext:"auth-user-pass"` | VPN config (often with embedded key) | record, stop |
| `site:{domain} ext:rdp intext:"username:s:"` | saved RDP connection | record host, stop |
| `site:{domain} ext:kdbx OR ext:kdb` | KeePass databases | record, stop |
| `site:{domain} ext:tfstate OR inurl:terraform.tfstate` | Terraform state: keys, resource IDs | confirm, stop |
| `site:{domain} ext:tfvars intext:password` | Terraform variables | confirm, stop |
| `site:{domain} inurl:.terraform OR inurl:.terraformrc` | Terraform dir/CLI creds | confirm, stop |
| `site:{domain} inurl:serverless.yml OR inurl:.serverless` | serverless config with env | read, stop |
| `site:{domain} inurl:docker-compose.yml intext:environment` | compose files with env secrets | read, stop |
| `site:{domain} inurl:Dockerfile intext:ENV intext:KEY` | Dockerfile baked secrets | read, stop |
| `site:{domain} inurl:.gitlab-ci.yml OR inurl:.travis.yml OR inurl:Jenkinsfile` | CI config served by web server | read, stop |
| `site:{domain} inurl:.bash_history OR inurl:.zsh_history OR inurl:.mysql_history` | shell history with commands and passwords | read, stop |
| `site:{domain} inurl:.ssh/known_hosts OR inurl:.ssh/config` | SSH layout of internal hosts | record hosts, stop |
| `site:{domain} inurl:sftp-config.json OR inurl:.ftpconfig OR inurl:filezilla.xml` | SFTP/FTP creds from editors | read, stop |
| `site:{domain} inurl:.vscode/sftp.json` | VS Code SFTP plugin creds | read, stop |
| `site:{domain} inurl:.idea/workspace.xml` | JetBrains workspace, DB sources | read, stop |
| `site:{domain} inurl:.DS_Store` | directory listing leak | parse with ds_store reader, stop |
| `site:{domain} inurl:composer.json OR inurl:package.json OR inurl:Gemfile.lock` | dependency manifest served from webroot | map versions to CVEs |
| `site:{domain} inurl:swagger.json OR inurl:openapi.json OR inurl:openapi.yaml` | API definitions with servers and keys | pull full spec |
| `site:{domain} inurl:firebase.json OR inurl:.firebaserc` | Firebase project IDs | test project rules |
| `site:{domain} inurl:google-services.json OR inurl:GoogleService-Info.plist` | mobile Firebase config | test the keys' restrictions |
| `site:{domain} inurl:config.js intext:apiKey` | client config with keys | validate key scope |
| `site:{domain} ext:js intext:"AIza"` | Google API keys in scripts | test API restrictions, stop |
| `site:{domain} ext:js intext:"sk_live_"` | Stripe live secret in script | validate read-only, stop |
| `site:{domain} ext:js intext:"AKIA"` | AWS keys in script | validate, stop |
| `site:{domain} ext:js intext:"-----BEGIN"` | embedded private key | record, stop |
| `site:{domain} ext:js (intext:"client_secret" OR intext:"clientSecret")` | OAuth secrets shipped to browser | validate, stop |
| `site:{domain} ext:log intext:"Authorization: Bearer"` | logs with tokens | validate, stop |
| `site:{domain} ext:log intext:"exception" intext:"at com."` | Java app logs | read paths and hosts |
| `site:{domain} ext:log inurl:access OR inurl:error OR inurl:debug` | server logs with URLs and tokens | confirm, stop |
| `site:{domain} inurl:storage/logs/laravel.log` | Laravel log (stack traces, tokens) | read, stop |
| `site:{domain} inurl:wp-content/debug.log` | WordPress debug log | read, stop |
| `site:{domain} inurl:npm-debug.log OR inurl:yarn-error.log` | tooling logs with paths and tokens | read, stop |
| `site:{domain} ext:sh intext:password OR intext:curl intext:Authorization` | deploy scripts with creds | read, stop |
| `site:{domain} ext:ps1 intext:password OR intext:ConvertTo-SecureString` | PowerShell with creds | read, stop |
| `site:{domain} ext:py intext:password OR intext:api_key` | scripts served from webroot | read, stop |
| `site:{domain} ext:inc intext:password OR intext:mysql_connect` | PHP includes served as text | read, stop |
| `site:{domain} ext:conf intext:password OR inurl:nginx.conf OR inurl:httpd.conf` | server configs | read internal hosts, stop |
| `site:{domain} intext:"DOCUMENT_ROOT" intext:"SERVER_ADDR" ext:php` | phpinfo variants | same |

### Backups and dumps

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intitle:"index of" "backup.sql"` | SQL dumps in a listing | confirm size, sample header only |
| `site:{domain} intitle:"index of" "dump.sql" OR "db.sql" OR "database.sql"` | named dumps | same |
| `site:{domain} intitle:"index of" "backup.zip" OR "backup.tar.gz" OR "site.zip" OR "www.zip"` | full-site archives | HEAD only, note size |
| `site:{domain} ext:sql intext:"INSERT INTO"` | dump contents indexed | confirm served, sample, stop |
| `site:{domain} ext:sql intext:"CREATE TABLE" intext:"users"` | schema dump with users table | same |
| `site:{domain} ext:sql intext:"phpMyAdmin SQL Dump"` | phpMyAdmin exports | same |
| `site:{domain} ext:sql intext:"mysqldump"` | mysqldump files | same |
| `site:{domain} ext:dump OR ext:dmp OR ext:bak intext:"PostgreSQL database dump"` | pg_dump files | same |
| `site:{domain} ext:csv intext:"password" intext:"email"` | user export CSV | field names and row count only |
| `site:{domain} inurl:backup ext:zip OR ext:tar OR ext:gz OR ext:rar` | backup archives by path | HEAD, note size |
| `site:{domain} inurl:/backup/ OR inurl:/backups/ OR inurl:/bak/ OR inurl:/old/` | backup directories | list, stop |
| `site:{domain} inurl:/db/ OR inurl:/database/ OR inurl:/dumps/ OR inurl:/export/` | database directories | list, stop |
| `site:{domain} inurl:site.tar OR inurl:site.zip OR inurl:www.tar.gz OR inurl:public_html.zip` | source archive | HEAD, white-box target |
| `site:{domain} inurl:web.zip OR inurl:src.zip OR inurl:source.zip OR inurl:code.zip` | source archives | same |
| `site:{domain} intitle:"index of" "wwwroot.zip" OR "html.tar.gz" OR "public.zip"` | webroot archives | same |
| `site:{domain} inurl:.sql.gz OR inurl:.sql.zip OR inurl:.sql.bz2` | compressed dumps | HEAD, stop |
| `site:{domain} inurl:.bak OR inurl:.old OR inurl:.orig OR inurl:.save OR inurl:~ ext:php` | source backups served as text | read once, stop |
| `site:{domain} ext:swp OR ext:swo` | vim swap files with source | fetch, stop |
| `site:{domain} inurl:.zip intitle:"index of" "export"` | exports | HEAD, stop |
| `site:{domain} ext:mdb OR ext:accdb` | Access databases | HEAD, stop |
| `site:{domain} ext:bson OR ext:ldif OR ext:dit` | Mongo, LDAP, AD dumps | HEAD, stop |
| `site:{domain} ext:pcap OR ext:har` | captures and HAR with tokens | confirm, stop |
| `site:{domain} ext:ica OR ext:vmdk OR ext:ova OR ext:iso inurl:backup` | VM and image backups | HEAD, stop |

### Documents and PII

| Query | Finds | Next |
|---|---|---|
| `site:{domain} ext:pdf intitle:FOUO` | For Official Use Only PDFs (public-sector programs) | report, do not redistribute |
| `site:{domain} ext:xlsx OR ext:xls intext:"ssn" OR intext:"date of birth"` | spreadsheets with identity data | field names and row count only |
| `site:{domain} ext:xlsx OR ext:csv intext:"password"` | credential sheets | sample 1 row, stop |
| `site:{domain} ext:xlsx OR ext:csv intext:"api key" OR intext:"secret"` | key inventories | same |
| `site:{domain} ext:xls OR ext:xlsx intext:"customer" intext:"email" intext:"phone"` | customer lists | counts only |
| `site:{domain} ext:csv intext:"first name" intext:"last name" intext:"email"` | people exports | counts only |
| `site:{domain} ext:csv OR ext:xlsx intext:"iban" OR intext:"card number"` | payment data | counts only |
| `site:{domain} ext:docx OR ext:doc intext:"username" intext:"password"` | credential docs | sample, stop |
| `site:{domain} ext:docx OR ext:pdf intext:"VPN" intext:"password"` | onboarding docs with VPN creds | sample, stop |
| `site:{domain} ext:pdf intext:"penetration test" OR intext:"vulnerability assessment"` | pentest reports (leaked findings) | note, report |
| `site:{domain} ext:pdf intext:"architecture" intext:"internal"` | internal design docs | record hostnames |
| `site:{domain} ext:pptx OR ext:ppt intext:"internal" intext:"roadmap"` | internal slides | record |
| `site:{domain} ext:pdf OR ext:docx intext:"invoice" intext:"bank"` | financial documents | counts only |
| `site:{domain} ext:pdf intext:"employee" intext:"salary"` | HR documents | counts only |
| `site:{domain} ext:pdf OR ext:docx intext:"contract" intext:"signed"` | contracts | record |
| `site:{domain} inurl:/uploads/ OR inurl:/upload/ ext:pdf intext:"passport"` | identity scans in upload dirs | confirm, stop |
| `site:{domain} inurl:/wp-content/uploads/ ext:xlsx OR ext:csv OR ext:sql` | non-media files in WP uploads | fetch, stop |
| `site:{domain} inurl:/wp-content/uploads/ ext:pdf intext:"confidential"` | WP uploads with confidential PDFs | same |
| `site:{domain} inurl:/sites/default/files/ ext:sql OR ext:xlsx OR ext:csv` | Drupal files directory | same |
| `site:{domain} inurl:/media/ ext:sql OR ext:csv OR ext:zip` | Magento/Django media with data | same |
| `site:{domain} inurl:/export OR inurl:/exports ext:csv` | export directories | counts only |
| `site:{domain} inurl:/reports/ ext:pdf OR ext:xlsx intext:"internal"` | internal reports | record |
| `site:{domain} inurl:/invoices/ OR inurl:/receipts/ ext:pdf` | guessable invoice storage (IDOR pivot) | pattern for IDOR test |
| `site:{domain} inurl:/documents/ OR inurl:/attachments/ OR inurl:/files/ ext:pdf` | attachment storage paths | note naming pattern |
| `site:{domain} ext:pdf inurl:token OR inurl:signature OR inurl:expires` | signed document URLs indexed | check expiry and reuse |
| `site:{domain} inurl:download.php?file= OR inurl:download?file= OR inurl:getfile?name=` | file-fetch endpoints | test traversal |
| `site:{domain} inurl:/proxy?url= OR inurl:/image?url= OR inurl:/fetch?url=` | proxy and fetch endpoints | SSRF candidates |

### Admin panels and dashboards

| Query | Finds | Next |
|---|---|---|
| `site:{domain} inurl:/dashboard/snapshot` | public Grafana snapshots | read, report data |
| `site:{domain} intitle:"Sign in [Jenkins]" OR inurl:/securityRealm/` | Jenkins login | version, anonymous jobs |
| `site:{domain} inurl:/jenkins/ intext:"Manage Jenkins"` | Jenkins with admin menus visible | confirm, stop |
| `site:{domain} intitle:"Alertmanager"` | Alertmanager | read alerts and silences |
| `site:{domain} intitle:"Rundeck" inurl:/user/login` | Rundeck | version, default creds documented |
| `site:{domain} intitle:"Rancher"` | Rancher | version |
| `site:{domain} intitle:"Kubernetes Dashboard"` | k8s dashboard | skip-login check |
| `site:{domain} intitle:"Traefik" intext:"Providers"` | Traefik dashboard | read routes |
| `site:{domain} intitle:"Consul by HashiCorp"` | Consul UI | read services, KV |
| `site:{domain} intitle:"Vault" inurl:/ui/vault` | HashiCorp Vault UI | seal state, stop |
| `site:{domain} intitle:"Nexus Repository Manager"` | Nexus | anonymous repos |
| `site:{domain} intitle:"Artifactory" inurl:/ui/` | Artifactory | anonymous repos |
| `site:{domain} intitle:"TeamCity" inurl:/login.html` | TeamCity | guest login |
| `site:{domain} intitle:"Bamboo" inurl:/userlogin` | Bamboo | anonymous plans |
| `site:{domain} intitle:"GitLab" inurl:/explore` | GitLab public projects | list projects, mine source |
| `site:{domain} intitle:"Gitea" intext:"Powered by Gitea"` | Gitea | public repos |
| `site:{domain} intitle:"Gerrit Code Review"` | Gerrit | public changes |
| `site:{domain} intitle:"Sentry" inurl:/auth/login` | self-hosted Sentry | anonymous org, DSNs |
| `site:{domain} intitle:"Metabase" inurl:/auth/login` | Metabase | public questions, setup |
| `site:{domain} inurl:/public/question/ OR inurl:/public/dashboard/` | Metabase public links | read data exposed |
| `site:{domain} intitle:"Redash" inurl:/login` | Redash | public dashboards |
| `site:{domain} intitle:"Apache Superset" inurl:/login` | Superset | default creds documented |
| `site:{domain} intitle:"Zabbix" inurl:zabbix.php` | Zabbix | guest access |
| `site:{domain} intitle:"Nagios" inurl:/nagios` | Nagios | host inventory |
| `site:{domain} intitle:"Netdata dashboard"` | Netdata | read metrics and hosts |
| `site:{domain} intitle:"Graylog" inurl:/search` | Graylog | read logs |
| `site:{domain} intitle:"Splunk" inurl:/en-US/account/login` | Splunk | version |
| `site:{domain} intitle:"Apache Kafka" OR intitle:"Kafdrop" OR intitle:"AKHQ" OR intitle:"Kafka UI"` | Kafka UIs | topic list |
| `site:{domain} intitle:"MLflow" OR intitle:"Streamlit" OR intitle:"Gradio"` | ML tooling | read, stop |
| `site:{domain} intitle:"Webmin" OR intitle:"Cockpit" OR intitle:"cPanel" inurl:2083 OR inurl:10000` | host panels | version |
| `site:{domain} intitle:"Kong Manager" OR intitle:"Konga"` | Kong admin | read routes |
| `site:{domain} intitle:"MinIO Console"` | MinIO | version, anonymous buckets |
| `site:{domain} intitle:"Mailpit" OR intitle:"MailHog" OR intitle:"smtp4dev"` | dev mail catchers (reset links inside) | read, stop |
| `site:{domain} intitle:"Keycloak" inurl:/auth/admin OR inurl:/admin/master` | Keycloak admin | realm list, open registration |
| `site:{domain} intitle:"Selenium Grid" OR inurl:/wd/hub` | Selenium Grid | session API reachable |
| `site:{domain} intitle:"Docker Registry" OR inurl:/v2/_catalog` | Docker registry | catalog, pull manifests |
| `site:{domain} inurl:/h2-console OR inurl:/console intitle:"H2 Console"` | H2 console (RCE class) | report, stop |
| `site:{domain} inurl:/nginx_status OR inurl:/stub_status` | nginx status | version, stop |
| `site:{domain} inurl:/php-fpm/status OR inurl:/fpm-status` | PHP-FPM status | read, stop |
| `site:{domain} inurl:/.well-known/jwks.json OR inurl:/.well-known/openid-configuration` | IdP metadata | map endpoints and issuers |
| `site:{domain} inurl:/admin/login OR inurl:/admin/login.php OR inurl:/administrator/index.php` | admin logins | check default creds documented |
| `site:{domain} inurl:/admin intext:"Dashboard" intext:"Logout" -intext:"Sign in"` | admin pages rendered without login | confirm unauth, stop |
| `site:{domain} inurl:/cms/ OR inurl:/backend/ OR inurl:/manage/ OR inurl:/control/ intitle:login` | CMS back ends | check auth |
| `site:{domain} intitle:"Control Panel" OR intitle:"Admin Console" OR intitle:"Management Console"` | generic consoles | check auth |
| `site:{domain} intitle:"Welcome to nginx!" OR intitle:"Apache2 Ubuntu Default Page"` | default pages (unconfigured or forgotten host) | probe vhost, record IP |
| `site:{domain} intitle:"IIS Windows Server" OR intitle:"Test Page for the Apache HTTP Server"` | default server pages | same |

### Errors and debug

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intext:"Fatal error" intext:"on line" ext:php` | PHP fatals with paths | read paths |
| `site:{domain} intext:"Warning: include" OR intext:"Warning: require" intext:"failed to open stream"` | PHP include errors (LFI hint) | test file param |
| `site:{domain} intext:"Uncaught exception" intext:"Stack trace:" intext:"thrown in"` | PHP stack traces | read paths |
| `site:{domain} intext:"Request Method:" intext:"Request URL:" intext:"Django Version:"` | Django debug 404/500 | read settings |
| `site:{domain} intext:"Whoops, looks like something went wrong"` | Laravel debug | check `APP_DEBUG`, ignition |
| `site:{domain} intext:"Ignition" intext:"Laravel" intext:"stack"` | Laravel Ignition debug | `_ignition` RCE class if old |
| `site:{domain} intext:"Rails.root:" intext:"Application Trace"` | Rails dev error | read paths |
| `site:{domain} intext:"Symfony Exception" OR intext:"Symfony Profiler"` | Symfony debug | `_profiler` |
| `site:{domain} intext:"Express" intext:"at Layer.handle"` | Node stack traces | read paths and modules |
| `site:{domain} intext:"Cannot GET /" OR intext:"Cannot POST /"` | Express routes | note framework |
| `site:{domain} intext:"ORA-00933" OR intext:"ORA-01756" OR intext:"ORA-00921"` | Oracle errors | SQLi candidate |
| `site:{domain} intext:"Microsoft OLE DB Provider" OR intext:"ODBC SQL Server Driver"` | MSSQL errors | SQLi candidate |
| `site:{domain} intext:"pg_query()" OR intext:"PG::" OR intext:"PSQLException"` | PostgreSQL errors | SQLi candidate |
| `site:{domain} intext:"MongoError" OR intext:"MongoServerError"` | Mongo errors | NoSQLi candidate |
| `site:{domain} intext:"java.lang." intext:"at org.springframework"` | Java traces with Spring | read versions |
| `site:{domain} intext:"javax.servlet.ServletException" OR intext:"org.apache.jasper"` | servlet errors | read versions |
| `site:{domain} intext:"Powered by Tomcat" intext:"Apache Tomcat/"` | Tomcat version leak | version to CVE |
| `site:{domain} intext:"Index of /" intext:"Apache/" intext:"Server at"` | listings with server version | read |
| `site:{domain} intext:"mod_perl" OR intext:"mod_python" intext:"Error"` | module errors | version |
| `site:{domain} intext:"Call Stack" intext:"Microsoft.AspNetCore"` | ASP.NET Core dev exception | read paths, secrets |
| `site:{domain} intext:"ElmahHandler" OR inurl:elmah.axd` | ELMAH error log viewer | read session ids, stop |
| `site:{domain} inurl:trace.axd intext:"Application Trace"` | ASP.NET trace viewer | read requests and cookies, stop |
| `site:{domain} intext:"X-Powered-By" intext:"X-AspNet-Version" ext:txt` | header dumps | version |
| `site:{domain} intext:"mysqli_sql_exception" OR intext:"mysql_fetch_array() expects"` | MySQL runtime errors | SQLi candidate |
| `site:{domain} intext:"unterminated quoted string" OR intext:"unclosed quotation mark"` | injection error text | SQLi candidate |
| `site:{domain} intext:"XPathException" OR intext:"System.Xml.XPath"` | XPath errors | XPath injection |
| `site:{domain} intext:"Undefined variable" intext:"Notice:" ext:php` | PHP notices | read paths |

### Directory listings

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intitle:"index of" "parent directory" "last modified"` | open listings | open each, note sensitive names |
| `site:{domain} intitle:"index of" "wp-content/uploads"` | WP uploads listing | sample names only |
| `site:{domain} intitle:"index of" "logs" OR "log" ".log"` | log listings | read names |
| `site:{domain} intitle:"index of" "ssh" OR ".ssh"` | SSH key dirs | confirm, stop |
| `site:{domain} intitle:"index of" ".aws" OR "credentials"` | AWS credential dir | confirm, stop |
| `site:{domain} intitle:"index of" "upload" OR "uploads" OR "files" ext:php` | upload dirs with scripts | note |
| `site:{domain} intitle:"index of" ".sql" OR ".bak" OR ".zip" "Size"` | archives with sizes | HEAD only |
| `site:{domain} intitle:"Directory listing for /"` | Python http.server listing | list, stop |
| `site:{domain} intitle:"Directory Listing For" intext:"Tomcat"` | Tomcat listing | list |
| `site:{domain} intext:"Directory Listing Denied" OR intext:"Directory Listing"` | IIS listing state | note |
| `site:{domain} intitle:"Index of" intext:"nginx" "autoindex"` | nginx autoindex | list |
| `site:{domain} intitle:"Browsing" intext:"Name" intext:"Last modified" ext:html` | lighttpd/other listings | list |

### Auth, SSO and parameters

| Query | Finds | Next |
|---|---|---|
| `site:{domain} inurl:oauth/authorize OR inurl:/authorize?client_id=` | OAuth authorize endpoints | note client_id, redirect handling |
| `site:{domain} inurl:redirect_uri= OR inurl:redirect_url= OR inurl:returnTo=` | redirect parameters on auth flows | open-redirect and token-leak test |
| `site:{domain} inurl:saml OR inurl:/sso/ OR inurl:/adfs/ls OR inurl:SAMLRequest=` | SAML/SSO endpoints | read metadata |
| `site:{domain} inurl:/.well-known/ OR inurl:/oauth2/ OR inurl:/connect/authorize` | OIDC endpoints | map IdP |
| `site:{domain} inurl:invite_code= OR inurl:invitation= OR inurl:invite_token=` | invite links indexed | check reuse and expiry, report |
| `site:{domain} inurl:token= inurl:reset OR inurl:verify OR inurl:confirm` | reset and confirm links indexed (paid pattern) | test if still valid, report, never use |
| `site:{domain} inurl:confirmation_token= OR inurl:reset_password_token=` | Devise-style tokens indexed | same |
| `site:{domain} inurl:access_token= OR inurl:api_key= OR inurl:apikey=` | tokens in URLs | validate once, stop |
| `site:{domain} inurl:session= OR inurl:sessionid= OR inurl:sid= OR inurl:jsessionid` | session ids in URLs | confirm live, report |
| `site:{domain} inurl:"magic" OR inurl:"login?token=" OR inurl:"signin?token="` | passwordless login links | same |
| `site:{domain} inurl:unsubscribe inurl:email= OR inurl:id=` | unsubscribe endpoints (IDOR, paid pattern) | test enumeration |
| `site:{domain} inurl:?email= OR inurl:&email=` | email in URL parameters | PII leak in logs/Referer |
| `site:{domain} inurl:/join/ OR inurl:/join? inurl:code=` | invite/join links with codes | enumerate pattern |
| `site:{domain} inurl:callback= OR inurl:cb= OR inurl:jsonp=` | JSONP endpoints | cross-origin read test |
| `site:{domain} inurl:/api/v1/users OR inurl:/api/users OR inurl:/users/me` | user API routes | IDOR/BOLA candidates |
| `site:{domain} inurl:/api/ ext:json intext:"email"` | JSON API responses indexed | read leaked fields |
| `site:{domain} inurl:/export?format= OR inurl:/download?id= OR inurl:/report?id=` | export endpoints | IDOR test |
| `site:{domain} inurl:/print?id= OR inurl:/pdf?id= OR inurl:/invoice?id=` | document render endpoints | IDOR and SSRF test |
| `site:{domain} inurl:template= OR inurl:view= OR inurl:layout= OR inurl:theme=` | template/include parameters | traversal and SSTI test |
| `site:{domain} inurl:xml= OR inurl:feed= OR inurl:rss= OR inurl:import=` | feed/import parameters | XXE and SSRF test |
| `site:{domain} inurl:webhook OR inurl:callback_url= OR inurl:notify_url=` | webhook params | SSRF test |
| `site:{domain} inurl:proxy= OR inurl:forward= OR inurl:target= OR inurl:uri=` | proxy-style params | SSRF test |
| `site:{domain} inurl:continue= OR inurl:goto= OR inurl:out= OR inurl:view= OR inurl:to= inurl:http` | more redirect params | open redirect test |
| `site:{domain} inurl:lang= OR inurl:locale= OR inurl:language= ext:php` | locale file parameters | LFI test |
| `site:{domain} inurl:sort= OR inurl:order= OR inurl:orderby= OR inurl:column=` | ordering params | SQLi test |
| `site:{domain} inurl:callback inurl:login ext:php` | PHP callback logins | review |
| `site:{domain} inurl:"/register" OR inurl:"/signup" intext:"invite only" OR intext:"admin"` | registration flows | role field tests |
| `site:{domain} inurl:?author=1 OR inurl:/author/admin` | WP author enumeration | note login names |

### Staging, dev and internal

| Query | Finds | Next |
|---|---|---|
| `site:*.{domain} inurl:staging OR inurl:stage OR inurl:uat OR inurl:preprod` | staging hosts | probe, compare auth |
| `site:staging.{domain} OR site:stage.{domain} OR site:dev.{domain} OR site:test.{domain} OR site:uat.{domain}` | conventional hostnames | probe, record |
| `site:qa.{domain} OR site:sandbox.{domain} OR site:demo.{domain} OR site:beta.{domain} OR site:preview.{domain}` | more pre-prod names | same |
| `site:internal.{domain} OR site:intranet.{domain} OR site:corp.{domain} OR site:vpn.{domain}` | internal-named hosts indexed | probe, record |
| `site:*.{domain} intitle:"staging" OR intitle:"development" OR intitle:"test environment"` | pages that say so | probe, record |
| `site:*.{domain} intext:"under construction" OR intext:"coming soon" OR intext:"maintenance"` | half-built hosts | probe paths |
| `site:*.{domain} intext:"lorem ipsum" OR intext:"test user" OR intext:"dummy"` | placeholder apps | probe |
| `site:*.{domain} inurl:jenkins OR inurl:gitlab OR inurl:jira OR inurl:confluence OR inurl:bitbucket` | tooling hosts | check auth |
| `site:*.{domain} inurl:grafana OR inurl:kibana OR inurl:prometheus OR inurl:sentry` | monitoring hosts | check auth |
| `site:*.{domain} inurl:vpn OR inurl:remote OR inurl:citrix OR inurl:rdweb OR inurl:owa` | remote-access gateways | version, CVE surface |
| `site:*.{domain} inurl:.herokuapp.com OR inurl:.azurewebsites.net OR inurl:.cloudfront.net` | cloud-origin references | record, check takeover |
| `site:*.{domain} intext:"There isn't a GitHub Pages site here" OR intext:"NoSuchBucket"` | dangling subdomain pages | takeover check |
| `site:*.{domain} intext:"Heroku \| No such app" OR intext:"The specified bucket does not exist"` | takeover fingerprints | takeover check |
| `site:*.{domain} intext:"Sorry, this shop is currently unavailable" OR intext:"Fastly error: unknown domain"` | more takeover fingerprints | takeover check |
| `site:{domain} intext:"test@" OR intext:"password: test" OR intext:"admin / admin"` | test credentials in pages | confirm only, stop |
| `site:{domain} inurl:/test/ OR inurl:/tests/ OR inurl:/phpunit OR inurl:/vendor/phpunit` | test dirs and exposed PHPUnit (RCE class) | report, stop |

### Cloud storage

| Query | Finds | Next |
|---|---|---|
| `site:s3.amazonaws.com "{brand}" filetype:sql OR filetype:csv OR filetype:xlsx` | S3 objects with data files | test listing, sample name only |
| `site:s3.amazonaws.com inurl:{brand} -inurl:github` | bucket paths containing brand | list, confirm owner |
| `site:storage.googleapis.com "{brand}" confidential OR backup OR internal` | GCS objects | list, confirm owner |
| `site:{brand}.blob.core.windows.net OR site:blob.core.windows.net "{brand}" sig=` | Azure blobs and SAS tokens | check `sp`/`se`/`srt`, stop |
| `"sv=20" "sig=" "{domain}"` | SAS tokens near the target | same |
| `site:cloudfront.net "{domain}" ext:pdf OR ext:xlsx OR ext:sql` | CDN-served private files | confirm owner |

### Third-party SaaS leaks

| Query | Finds | Next |
|---|---|---|
| `site:trello.com "{domain}" password OR credentials OR token` | public Trello cards with creds | read, validate, stop |
| `site:trello.com "{brand}" inurl:/b/` | public boards by brand | read |
| `site:{brand}.atlassian.net inurl:/wiki/spaces OR inurl:/browse/` | public Confluence and Jira | read for creds, hosts |
| `site:atlassian.net "{domain}" intext:"password" OR intext:"api key"` | Atlassian pages with secrets | read, stop |
| `site:jira.{domain} OR site:confluence.{domain} OR site:wiki.{domain}` | self-hosted Atlassian | check anonymous |
| `site:docs.google.com/spreadsheets "{brand}" OR "{domain}"` | public Google Sheets | counts only |
| `site:docs.google.com/document "{domain}" internal OR confidential` | public Google Docs | read, report |
| `site:sharepoint.com "{brand}" inurl:personal OR inurl:/:b:/ OR inurl:/:x:/` | anonymous-link SharePoint/OneDrive files | confirm owner, report |
| `site:{brand}.sharepoint.com inurl:_layouts OR inurl:/sites/` | tenant sites indexed | read |
| `site:docs.google.com/presentation OR site:slides.com "{brand}" internal` | decks | read |
| `site:{brand}.zendesk.com inurl:/attachments/ OR inurl:/hc/` | Zendesk help center and attachments | read attachment names |
| `site:{brand}.freshdesk.com OR site:{brand}.helpscoutdocs.com OR site:{brand}.intercom.help` | support portals | read |
| `site:{brand}.my.salesforce.com OR site:{brand}.force.com OR site:{brand}.lightning.force.com` | Salesforce and Experience Cloud | guest access test |
| `site:{brand}.service-now.com` | ServiceNow instance | public widgets |
| `site:{brand}.okta.com OR site:{brand}.oktapreview.com OR site:{brand}.auth0.com` | IdP tenants | map |
| `site:{brand}.my.site.com OR site:{brand}.secure.force.com` | Salesforce community | guest records |
| `site:pastebin.com "{domain}" password OR token OR key` | paste leaks | read, validate |
| `site:pastebin.com "{brand}" "BEGIN RSA PRIVATE KEY"` | pasted keys | validate, stop |
| `site:gist.github.com "{domain}" password OR token OR secret` | gist leaks | read, validate |
| `site:gitlab.com inurl:/snippets "{domain}"` | GitLab snippets | read |
| `site:bitbucket.org "{domain}" inurl:/snippets/` | Bitbucket snippets | read |
| `site:stackoverflow.com "{domain}" password OR token OR "api_key"` | developers pasting config | read, validate |
| `site:trello.com OR site:pastebin.com OR site:gist.github.com "{brand}" "internal"` | internal mentions on 3rd-party | read |
| `site:github.com "{domain}" inurl:/issues password OR token` | secrets pasted into issues | read, validate |
| `site:gitlab.com OR site:github.com "{brand}" filetype:env` | env files in public repos | validate, stop |
| `site:bugcrowd.com OR site:hackerone.com "{domain}" disclosed` | prior reports of this target | read, avoid duplicates |

### Advanced: secrets and leaks with tight signatures

Chained dorks: path or extension plus a value-shaped `intext` signature, with
negatives to drop docs, blogs and mirrors. Add `after:2023-01-01` to cut stale
cache. Treat `-site:github.io -inurl:docs -inurl:blog` as the default noise filter.

| Query | Finds | Next |
|---|---|---|
| `site:{domain} ext:env intext:"SECRET_KEY_BASE=" OR intext:"JWT_SECRET=" -intext:"changeme"` | signing secrets in env files | record, never forge tokens, stop |
| `site:{domain} ext:env intext:"STRIPE_SECRET=sk_live_" OR intext:"STRIPE_SECRET_KEY=sk_live_"` | live Stripe key in env | validate read-only, stop |
| `site:{domain} ext:env intext:"MAIL_PASSWORD=" intext:"MAIL_HOST=" -intext:"null"` | SMTP creds in env | validate login only if in scope, stop |
| `site:{domain} ext:env intext:"REDIS_PASSWORD=" OR intext:"MONGO_URI=" OR intext:"DATABASE_URL=postgres"` | datastore URLs with creds | confirm served now, stop |
| `site:{domain} ext:yml intext:"spring.datasource.password" OR intext:"spring.datasource.url=jdbc"` | Spring Boot datasource config | confirm, stop |
| `site:{domain} ext:yml OR ext:yaml intext:"secret_key_base:" -intext:"<%="` | Rails production secrets | record, stop |
| `site:{domain} ext:json intext:"mongodb+srv://" OR intext:"postgres://" intext:"@" -intext:"user:pass"` | connection strings with creds in JSON | confirm, stop |
| `site:{domain} ext:xml intext:"<connectionStrings>" intext:"Password="` | ASP.NET web.config connection strings | confirm, stop |
| `site:{domain} inurl:web.config intext:"machineKey" intext:"validationKey"` | machineKey (ViewState RCE class) | record, report, stop |
| `site:{domain} inurl:appsettings.json intext:"ConnectionStrings" intext:"Password="` | .NET Core settings | confirm, stop |
| `site:{domain} ext:json intext:"private_key_id" intext:"client_email" intext:"iam.gserviceaccount.com"` | GCP service-account key JSON | validate read-only, stop |
| `site:{domain} ext:json intext:"apiKey" intext:"authDomain" intext:"databaseURL" intext:"storageBucket"` | full Firebase web config | test rules read-only, stop |
| `site:{domain} ext:js intext:"AKIA" intext:"secretAccessKey" -intext:"EXAMPLE"` | AWS key pair in client JS | validate with sts, stop |
| `site:{domain} ext:js intext:"xoxb-" OR intext:"xoxp-" OR intext:"xapp-1-"` | Slack tokens in JS | auth.test once, stop |
| `site:{domain} ext:js intext:"ghp_" OR intext:"github_pat_" OR intext:"glpat-"` | Git host tokens in JS | validate scope, stop |
| `site:{domain} ext:js intext:"sk-ant-" OR intext:"sk-proj-" OR intext:"hf_"` | LLM provider keys in JS | validate once, stop |
| `site:{domain} ext:js intext:"SG." intext:"SENDGRID" OR intext:"key-" intext:"mailgun"` | email API keys in JS | validate scope, stop |
| `site:{domain} ext:log intext:"password=" intext:"INFO" OR intext:"DEBUG" -intext:"password=****"` | logs with unmasked passwords | read one line, stop |
| `site:{domain} ext:log intext:"GET /" intext:"token=" intext:" 200 "` | access logs holding tokens in query strings | validate token once, stop |
| `site:{domain} ext:log intext:"Traceback (most recent call last)" intext:"File \"/"` | Python logs with server paths | read paths, stop |
| `site:{domain} ext:txt intext:"username" intext:"password" -inurl:readme -inurl:robots` | credential lists in text files | confirm, count lines only |
| `site:{domain} ext:csv intext:"@{domain}" intext:"password" OR intext:"hash"` | user export with credential column | field names and row count only |
| `site:{domain} ext:xlsx OR ext:xls intext:"@{domain}" intitle:"passwords" OR intitle:"credentials" OR intitle:"accounts"` | credential spreadsheets | read header row only, stop |
| `site:{domain} ext:pdf intext:"internal use only" OR intext:"confidential" after:2023-01-01` | recent internal PDFs | read metadata, report if sensitive |
| `site:{domain} ext:pdf OR ext:docx intext:"VPN" intext:"password" intext:"username" -inurl:help` | onboarding docs with default creds | confirm, stop |
| `site:{domain} ext:ppt OR ext:pptx intext:"architecture" intext:"internal" intext:"10." OR intext:"192.168."` | slides with internal topology | read, stop |
| `site:{domain} ext:sql intext:"INSERT INTO" intext:"@{domain}" intext:"password"` | dumps with employee rows | row count only, stop |
| `site:{domain} ext:sql intext:"-- Dump completed" OR intext:"-- Server version" intext:"CREATE DATABASE"` | mysqldump footer/header signature | HEAD, stop |
| `site:{domain} ext:bak OR ext:old intext:"<?php" intext:"password"` | PHP backups served as text | read one line, stop |
| `site:{domain} inurl:phpinfo.php intext:"Environment" intext:"HTTP_COOKIE" OR intext:"AWS_"` | phpinfo with env secrets | record, stop |
| `site:{domain} intext:"APP_KEY=base64:" -inurl:docs` | Laravel key pasted in a page | record, stop |
| `site:{domain} intext:"BEGIN OPENSSH PRIVATE KEY" OR intext:"BEGIN EC PRIVATE KEY" OR intext:"BEGIN DSA PRIVATE KEY"` | private keys of other types | identify what it opens, stop |
| `site:{domain} ext:pem OR ext:key intext:"PRIVATE KEY" -intext:"PUBLIC"` | key files by extension | record, stop |
| `site:{domain} ext:pfx OR ext:p12 OR ext:jks` | keystores | HEAD, stop |
| `site:{domain} intext:"-----BEGIN CERTIFICATE-----" intext:"-----BEGIN PRIVATE KEY-----"` | cert plus key bundle | record, stop |
| `site:{domain} ext:har intext:"Authorization" OR intext:"Set-Cookie"` | HAR captures with live sessions | check token age, stop |
| `site:{domain} ext:cap OR ext:pcap OR ext:pcapng` | packet captures | HEAD, stop |
| `site:{domain} ext:ipynb intext:"api_key" OR intext:"password" OR intext:"token" intext:"outputs"` | notebooks with secrets in outputs | validate once, stop |
| `site:{domain} inurl:.git/config intext:"[remote" intext:"url ="` | exposed git config with remote URL | `/.git/HEAD` probe, stop |
| `site:{domain} inurl:.git/config intext:"https://" intext:"@github.com"` | git remote with embedded token | validate scope, stop |
| `site:{domain} inurl:.svn/entries OR inurl:.svn/wc.db OR inurl:.hg/hgrc` | SVN/Mercurial metadata | confirm, stop |
| `site:{domain} inurl:CVS/Root OR inurl:CVS/Entries` | CVS metadata | confirm, stop |
| `site:{domain} inurl:/.env intext:"=" -inurl:github -inurl:docs after:2024-01-01` | recent indexed env files | fetch once, stop |
| `site:{domain} ext:conf intext:"AuthUserFile" OR intext:"AuthType Basic" inurl:htaccess` | htaccess auth file locations | read, stop |
| `site:{domain} inurl:ftpsync.settings OR inurl:.ftpconfig OR inurl:deployment-config.json` | editor deploy config | read, stop |
| `site:{domain} ext:xml intext:"<key>" intext:"AWSAccessKeyId" OR intext:"<secretKey>"` | cloud keys in XML | validate, stop |
| `site:{domain} ext:plist intext:"API_KEY" OR intext:"CLIENT_ID" OR intext:"GOOGLE_APP_ID"` | iOS plist with keys | test restrictions, stop |

### Advanced: exposed internal tooling

Precise title and body fingerprints. Add `-inurl:docs -inurl:demo` and keep the
`site:` scope; unscoped these return vendor demo sites.

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intitle:"Script Console [Jenkins]" OR intext:"Groovy script" inurl:/script` | Jenkins script console reachable | report as critical, do not execute, stop |
| `site:{domain} inurl:/computer/ intext:"Jenkins" intext:"Build Executor Status"` | Jenkins node list without login | read names, stop |
| `site:{domain} intext:"Dashboard [Jenkins]" intext:"New Item" intext:"People"` | Jenkins with anonymous read | job list, stop |
| `site:{domain} intitle:"Argo CD" intext:"Applications" -intext:"Sign in"` | Argo CD UI with anonymous view | read app list, stop |
| `site:{domain} intitle:"Argo Workflows" OR inurl:/workflows/argo` | Argo Workflows UI | read, stop |
| `site:{domain} intitle:"Airflow - DAGs" OR intext:"Apache Airflow" intext:"Recent Tasks"` | Airflow UI with DAGs list | read, stop |
| `site:{domain} intitle:"Airflow" inurl:/admin/airflow OR inurl:/home intext:"DAG Runs"` | Airflow without auth | read connections page exists, stop |
| `site:{domain} intitle:"Kubeflow Central Dashboard" OR intitle:"Kubeflow Pipelines"` | Kubeflow | note, stop |
| `site:{domain} intitle:"MLflow" intext:"Experiments" intext:"Models"` | MLflow tracking UI | read, stop |
| `site:{domain} intitle:"Jupyter Notebook" intext:"Files" intext:"Running" -intext:"Password"` | Jupyter without token | report, do not execute, stop |
| `site:{domain} intitle:"JupyterLab" OR inurl:/lab/workspaces OR inurl:/tree?token=` | JupyterLab, tokens in URL | report, stop |
| `site:{domain} intitle:"JupyterHub" intext:"Sign in with" OR inurl:/hub/login` | JupyterHub | open signup check, stop |
| `site:{domain} intitle:"Grafana" intext:"Home" intext:"Explore" -intext:"Welcome to Grafana Cloud"` | Grafana anonymous | datasources list, stop |
| `site:{domain} inurl:/api/datasources OR inurl:/api/search?query=` | Grafana anonymous API | read names, stop |
| `site:{domain} intitle:"Kibana" intext:"Discover" intext:"Visualize" -intext:"Log in"` | Kibana without auth | index patterns only, stop |
| `site:{domain} intitle:"OpenSearch Dashboards" OR inurl:/_dashboards/app/` | OpenSearch Dashboards | read, stop |
| `site:{domain} inurl:/app/kibana#/ OR inurl:/app/discover#/` | Kibana deep links indexed | read, stop |
| `site:{domain} intitle:"Prometheus Time Series Collection and Processing Server"` | Prometheus UI | read targets, stop |
| `site:{domain} inurl:/targets intext:"Prometheus" intext:"Endpoint" intext:"State"` | Prometheus targets (internal hosts) | record hosts, stop |
| `site:{domain} inurl:/api/v1/targets OR inurl:/api/v1/status/config` | Prometheus API leaking config | read, stop |
| `site:{domain} inurl:/federate?match` | Prometheus federation endpoint | note, stop |
| `site:{domain} intitle:"Consul" intext:"Services" intext:"Nodes" intext:"Key/Value"` | Consul UI | KV read check, stop |
| `site:{domain} inurl:/v1/catalog/services OR inurl:/v1/agent/self` | Consul HTTP API | read, stop |
| `site:{domain} intitle:"Nomad" intext:"Jobs" intext:"Clients" inurl:/ui/` | Nomad UI | note, stop |
| `site:{domain} inurl:/v1/sys/seal-status OR inurl:/v1/sys/health intext:"initialized"` | Vault API state | record seal state, stop |
| `site:{domain} intitle:"Traefik" intext:"HTTP Routers" OR inurl:/dashboard/#/` | Traefik dashboard | read routes, stop |
| `site:{domain} inurl:/api/rawdata OR inurl:/api/http/routers` | Traefik API | read, stop |
| `site:{domain} intitle:"HAProxy Statistics Report" OR intext:"Statistics Report for pid"` | HAProxy stats | read backends, stop |
| `site:{domain} intext:"Active connections:" intext:"server accepts handled requests"` | nginx stub_status | version, stop |
| `site:{domain} intitle:"Apache Status" intext:"Server Version" intext:"Total accesses"` | Apache server-status | read request URLs, stop |
| `site:{domain} intitle:"RabbitMQ Management" intext:"Overview" -intext:"Login"` | RabbitMQ management UI | check guest login, stop |
| `site:{domain} inurl:/api/overview intext:"rabbitmq_version"` | RabbitMQ API | version, stop |
| `site:{domain} inurl:/_cat/indices OR inurl:/_cat/nodes OR inurl:/_cluster/health` | Elasticsearch `_cat` | counts only, stop |
| `site:{domain} inurl:/_search?q= OR inurl:/_all/_search OR inurl:/_mapping` | Elasticsearch search endpoints | count only, stop |
| `site:{domain} inurl:/_security/user OR inurl:/_xpack OR inurl:/_license` | Elasticsearch security API | note auth state, stop |
| `site:{domain} intitle:"Solr Admin" OR inurl:/solr/#/ OR inurl:/solr/admin/cores` | Solr admin | core list, stop |
| `site:{domain} inurl:/solr/ inurl:/select?q= OR inurl:/admin/info/system` | Solr query and system info | version, stop |
| `site:{domain} inurl:/actuator/env OR inurl:/actuator/configprops` | Spring Boot env and configprops | read property names, stop |
| `site:{domain} inurl:/actuator/heapdump OR inurl:/heapdump` | Spring heap dump | HEAD only, do not download, stop |
| `site:{domain} inurl:/actuator/mappings OR inurl:/actuator/httptrace OR inurl:/actuator/loggers` | Actuator route and request trace | read, stop |
| `site:{domain} inurl:/actuator/gateway/routes OR inurl:/actuator/jolokia` | Spring Cloud Gateway and Jolokia | report, stop |
| `site:{domain} inurl:/jolokia/list OR inurl:/jolokia/read` | Jolokia JMX over HTTP | report, stop |
| `site:{domain} inurl:/api/v1/namespaces/default/pods OR inurl:/apis/apps/v1` | Kubernetes API anonymous | note, stop |
| `site:{domain} inurl:/metrics intext:"# HELP" intext:"# TYPE" intext:"go_goroutines" OR intext:"process_cpu_seconds_total"` | open Prometheus metrics | read labels for hosts, stop |
| `site:{domain} inurl:/debug/pprof OR inurl:/debug/vars intext:"cmdline"` | Go pprof and expvar | report, stop |
| `site:{domain} inurl:/server-status?auto OR inurl:/status?full` | Apache and PHP-FPM status | read, stop |
| `site:{domain} intitle:"phpMyAdmin" intext:"Server:" intext:"Databases" -intext:"Log in"` | phpMyAdmin without login | report, stop |
| `site:{domain} intitle:"Adminer" intext:"Login" intext:"System" intext:"Server"` | Adminer | check auth, stop |
| `site:{domain} intitle:"pgAdmin 4" OR intitle:"Mongo Express" OR intitle:"Redis Commander"` | DB web UIs | check auth, stop |
| `site:{domain} intitle:"Portainer" OR intitle:"Rancher" intext:"Initial setup"` | container UIs on first-run setup | report, stop |
| `site:{domain} intitle:"Harbor" intext:"Projects" OR inurl:/api/v2.0/projects` | Harbor registry public projects | list names, stop |
| `site:{domain} intitle:"SonarQube" inurl:/projects OR inurl:/api/components/search` | SonarQube anonymous | read project names, stop |
| `site:{domain} intitle:"Gitea" OR intitle:"Gogs" inurl:/explore/repos` | public Git forges | list repos, stop |
| `site:{domain} intitle:"phpPgAdmin" OR intitle:"Webmin" OR intitle:"Zabbix" intext:"Guest"` | admin panels with guest access | note, stop |
| `site:{domain} intitle:"Appsmith" OR intitle:"Retool" OR intitle:"Budibase" OR intitle:"Superblocks"` | internal app builders | public apps check, stop |
| `site:{domain} inurl:/app/ intext:"Retool" intext:"public"` | Retool public app | read, stop |
| `site:{domain} intitle:"n8n" OR intitle:"Node-RED" OR intitle:"Huginn" intext:"Workflows"` | automation tools | check owner setup, stop |
| `site:{domain} intitle:"Temporal Web UI" OR intitle:"Flower" intext:"Celery" OR intitle:"Bull Board"` | job queue dashboards | read job args, stop |
| `site:{domain} intitle:"Sidekiq" intext:"Busy" intext:"Scheduled" OR inurl:/sidekiq` | Sidekiq web | read, stop |
| `site:{domain} intitle:"Spark Master" OR intitle:"Hadoop" intext:"NameNode" OR intitle:"YARN"` | big-data UIs | note, stop |
| `site:{domain} intitle:"Dremio" OR intitle:"Trino" OR intitle:"Presto" intext:"Cluster Overview"` | query engines | note, stop |
| `site:{domain} intitle:"Swagger UI" intext:"Authorize" -inurl:petstore` | Swagger UI | pull spec, stop |
| `site:{domain} intitle:"ReDoc" OR inurl:/redoc OR inurl:/api-docs/redoc` | ReDoc | pull spec, stop |
| `site:{domain} intitle:"GraphQL Playground" OR intitle:"GraphiQL" OR intitle:"Apollo Sandbox" OR intitle:"Altair"` | GraphQL consoles | introspection check, stop |
| `site:{domain} inurl:/graphql OR inurl:/graphiql OR inurl:/v1/graphql intext:"query" ext:html` | GraphQL endpoint pages | introspection, stop |
| `site:{domain} inurl:/v3/api-docs OR inurl:/v2/api-docs OR inurl:/swagger-resources` | Springfox/springdoc specs | pull spec, stop |
| `site:{domain} inurl:/openapi.json intext:"paths" intext:"servers" -inurl:docs` | FastAPI/OpenAPI JSON | pull spec, stop |
| `site:{domain} inurl:/docs intext:"FastAPI" intext:"Swagger UI" OR inurl:/redoc` | FastAPI docs | pull spec, stop |
| `site:{domain} inurl:/_catalog OR inurl:/v2/_catalog intext:"repositories"` | Docker registry catalog | list names, stop |
| `site:{domain} inurl:/.well-known/ intext:"issuer" intext:"token_endpoint" intext:"jwks_uri"` | OIDC discovery doc | map IdP, stop |

### Advanced: framework debug pages and error signatures

| Query | Finds | Next |
|---|---|---|
| `site:{domain} intext:"APP_DEBUG" intext:"APP_KEY" intext:"Laravel" intext:"Environment variables"` | Laravel debug page with env dump | report, stop |
| `site:{domain} intext:"Ignition" intext:"vendor/laravel/framework" intext:"Stack trace"` | Laravel Ignition trace | report, stop |
| `site:{domain} intext:"vendor/symfony" intext:"Stack Trace" intext:"Symfony" -intext:"Documentation"` | Symfony exception page | report, stop |
| `site:{domain} intitle:"Symfony Profiler" OR inurl:/_profiler/ OR inurl:/_wdt/` | Symfony profiler | read tokens, stop |
| `site:{domain} intext:"Django" intext:"You're seeing this error because you have DEBUG = True"` | Django DEBUG=True | report, stop |
| `site:{domain} intext:"Using the URLconf defined in" intext:"Django tried these URL patterns"` | Django 404 route list | read routes, stop |
| `site:{domain} intext:"Werkzeug Debugger" OR intext:"The debugger caught an exception" OR inurl:console intext:"Interactive Console"` | Flask Werkzeug debugger | report as critical, do not use console, stop |
| `site:{domain} intext:"Action Controller: Exception caught" OR intext:"ActionController::RoutingError"` | Rails exception pages | report, stop |
| `site:{domain} intext:"Rails.root:" intext:"Framework Trace" intext:"Full Trace"` | Rails dev trace | report, stop |
| `site:{domain} intext:"Server Error in '/' Application" intext:"Stack Trace" intext:"Version Information"` | ASP.NET yellow screen | read versions, stop |
| `site:{domain} intext:"An unhandled exception occurred while processing the request" intext:"Microsoft.AspNetCore"` | ASP.NET Core dev page | report, stop |
| `site:{domain} intext:"Whitelabel Error Page" intext:"There was an unexpected error"` | Spring Boot default error | note framework, stop |
| `site:{domain} intext:"HTTP Status 500" intext:"Exception report" intext:"org.apache"` | Tomcat error with stack | read versions, stop |
| `site:{domain} intext:"Traceback (most recent call last)" intext:"site-packages" -inurl:docs` | Python tracebacks with paths | read paths, stop |
| `site:{domain} intext:"UnhandledPromiseRejection" OR intext:"at Object.<anonymous>" intext:"node_modules"` | Node traces | read paths, stop |
| `site:{domain} intext:"goroutine" intext:"panic:" intext:".go:"` | Go panic traces | read paths, stop |
| `site:{domain} intext:"Caused by:" intext:"at java.base" OR intext:"at com.mysql.cj"` | Java traces with DB driver | read, stop |
| `site:{domain} intext:"Fatal error: Uncaught" intext:"PDOException" OR intext:"mysqli_sql_exception"` | PHP DB exceptions | read DSN, stop |
| `site:{domain} intext:"SQLSTATE[" intext:"Access denied for user" OR intext:"Connection refused"` | PDO error exposing DB user and host | record host, stop |
| `site:{domain} intext:"SQLSTATE[HY000]" OR intext:"SQLSTATE[42S02]" intext:"/var/www"` | PDO errors with web root | read, stop |
| `site:{domain} intext:"DEBUG = True" OR intext:"debug: true" ext:py OR ext:yml intext:"SECRET"` | debug flags in served configs | confirm, stop |
| `site:{domain} intext:"X-Debug-Token" OR intext:"X-Debug-Token-Link" ext:txt OR ext:log` | Symfony debug headers captured | read, stop |
| `site:{domain} inurl:/_ignition/execute-solution OR inurl:/_ignition/health-check` | Ignition RCE-class endpoint | report only, no probe beyond GET, stop |
| `site:{domain} inurl:/__clockwork OR inurl:/clockwork/app OR inurl:/_debugbar` | Clockwork and Debugbar profilers | report, stop |
| `site:{domain} inurl:/wp-content/debug.log intext:"PHP Notice" OR intext:"PHP Fatal error"` | WP debug log with paths | read, stop |

## 2. Code search (GitHub, GitLab, Sourcegraph)

Scope every pattern with `{scope}`: `org:{brand}`, a user, or `"{domain}"`
on GitHub; `"{domain}"` or `repo:` on Sourcegraph (add `patterntype:regexp`
for the regex forms). The secret pattern alone returns the whole internet;
the scope is what makes it the target's. Exclude noisy repos with `-repo:`.
Validate with `secret_validation` (one read-only call).

### AWS, GCP, Azure and cloud

| Query | Finds | Next |
|---|---|---|
| `{scope} AKIA` | AWS access key IDs | pair with secret nearby, validate, stop |
| `{scope} "aws_secret_access_key"` | AWS secret in config | validate, stop |
| `{scope} "AWS_SECRET_ACCESS_KEY" filename:.env` | env-file keys | validate, stop |
| `{scope} filename:credentials aws_access_key_id` | copied `~/.aws/credentials` | validate, stop |
| `{scope} "ASIA" "aws_session_token"` | temporary AWS credentials | note expiry, stop |
| `{scope} "amazonaws.com" "X-Amz-Signature"` | pre-signed URLs | check expiry |
| `{scope} "-----BEGIN" "iam" "aws"` | key files near IAM context | validate, stop |
| `{scope} "type": "service_account" "private_key"` | GCP service-account JSON | validate read-only, stop |
| `{scope} "client_email" "private_key_id"` | same, key-order variant | same |
| `{scope} "AIza" extension:js` | Google API keys in code | test restrictions, stop |
| `{scope} "AIza" filename:google-services.json` | Firebase/Android keys | test restrictions |
| `{scope} "ya29." OR "1//0"` | Google OAuth access and refresh tokens | validate once, stop |
| `{scope} "GOOGLE_APPLICATION_CREDENTIALS"` | pointers to key files | search the filename |
| `{scope} "AccountKey=" "DefaultEndpointsProtocol=https"` | Azure storage connection strings | validate, stop |
| `{scope} "SharedAccessSignature=" OR "sv=20" "sig="` | Azure SAS | check scope, stop |
| `{scope} "AZURE_CLIENT_SECRET" OR "azure_client_secret"` | Azure SP secrets | validate, stop |
| `{scope} "tenantId" "clientSecret" "subscriptionId"` | Azure service principal JSON | validate, stop |
| `{scope} "DOCKER_AUTH_CONFIG" OR "docker/config.json" "auth"` | registry auth | validate, stop |
| `{scope} filename:terraform.tfstate` | tfstate with secrets | read, stop |
| `{scope} filename:.tfvars password` | terraform variable secrets | read, stop |
| `{scope} "DO_API_TOKEN" OR "dop_v1_"` | DigitalOcean tokens | validate, stop |
| `{scope} "CF_API_TOKEN" OR "CLOUDFLARE_API_KEY" OR "CF_API_KEY"` | Cloudflare credentials | validate, stop |
| `{scope} "HEROKU_API_KEY" OR "heroku_api_key"` | Heroku API keys | validate, stop |
| `{scope} "ALIBABA_CLOUD_ACCESS_KEY" OR "LTAI"` | Alibaba keys | validate, stop |

### Source control, CI/CD and registries

| Query | Finds | Next |
|---|---|---|
| `{scope} "ghp_" OR "gho_" OR "ghs_" OR "github_pat_"` | GitHub tokens | validate scopes, stop |
| `{scope} "GITHUB_TOKEN" OR "GH_TOKEN" OR "GITHUB_PAT"` | token variable names | find value, validate, stop |
| `{scope} "glpat-"` | GitLab PATs | validate, stop |
| `{scope} "GITLAB_TOKEN" OR "CI_JOB_TOKEN" OR "GITLAB_PRIVATE_TOKEN"` | GitLab tokens | validate, stop |
| `{scope} "BITBUCKET_APP_PASSWORD" OR "bitbucket" "app_password"` | Bitbucket app passwords | validate, stop |
| `{scope} filename:.git-credentials` | stored git creds | validate, stop |
| `{scope} "https://" "@github.com" filename:.gitconfig OR filename:config` | creds in remote URLs | validate, stop |
| `{scope} "NPM_TOKEN" OR "npm_" "_authToken"` | npm tokens | validate read-only, stop |
| `{scope} filename:.npmrc "_auth"` | npm registry auth | validate, stop |
| `{scope} filename:.pypirc password` | PyPI upload credentials | validate, stop |
| `{scope} "pypi-AgEIcHlwaS5vcmc"` | PyPI API tokens | validate, stop |
| `{scope} "RUBYGEMS_API_KEY" OR "rubygems_"` | RubyGems keys | validate, stop |
| `{scope} "CIRCLE_TOKEN" OR "CIRCLECI_API_TOKEN"` | CircleCI tokens | validate, stop |
| `{scope} "TRAVIS_TOKEN" OR "travis" "api_token"` | Travis tokens | validate, stop |
| `{scope} "JENKINS_API_TOKEN" OR "JENKINS_PASSWORD" OR "jenkins" "apiToken"` | Jenkins creds | validate, stop |
| `{scope} "SONAR_TOKEN" OR "sonar.login"` | SonarQube tokens | validate read-only, stop |
| `{scope} "ARTIFACTORY_API_KEY" OR "ARTIFACTORY_PASSWORD" OR "AKCp8"` | Artifactory keys ($15,000 pattern) | validate, stop |
| `{scope} "NEXUS_PASSWORD" OR "sonatype" "password" filename:settings.xml` | Nexus creds | validate, stop |
| `{scope} "CODECOV_TOKEN" OR "COVERALLS_REPO_TOKEN"` | coverage upload tokens | record, low impact |
| `{scope} "SNYK_TOKEN" OR "SEMGREP_APP_TOKEN"` | scanner tokens | validate, stop |
| `{scope} "DOCKERHUB_TOKEN" OR "DOCKER_PASSWORD" OR "dckr_pat_"` | Docker Hub tokens | validate, stop |
| `{scope} "TF_VAR_" "password" OR "TFE_TOKEN" OR "atlasv1."` | Terraform Cloud tokens | validate, stop |
| `{scope} "VAULT_TOKEN" OR "hvs." OR "s.[A-Za-z0-9]{24}"` | Vault tokens | validate once, stop |
| `{scope} "KUBECONFIG" OR "client-certificate-data" OR "client-key-data"` | kubeconfig files | read server URL, stop |
| `{scope} filename:.kube/config` | kubeconfig | same |
| `{scope} "ANSIBLE_VAULT_PASSWORD" OR filename:vault_pass` | Ansible vault password | record, stop |
| `{scope} "$ANSIBLE_VAULT;"` | Ansible vault blobs | note |
| `{scope} path:.github/workflows "secrets." "echo"` | workflows that echo secrets | review for leak or injection |
| `{scope} path:.github/workflows "pull_request_target" "checkout"` | pwn-request workflow class | review, report with PoC |
| `{scope} path:.github/workflows "${{ github.event"` | script injection sinks | review |
| `{scope} filename:Jenkinsfile "password" OR "credentials("` | Jenkins pipeline secrets | read, validate |
| `{scope} filename:.travis.yml "secure:" OR "env:"` | CI env secrets | read, validate |
| `{scope} filename:.gitlab-ci.yml "password" OR "token"` | GitLab CI secrets | read, validate |
| `{scope} filename:buildspec.yml OR filename:cloudbuild.yaml "key"` | cloud build secrets | read, validate |

### Payment, messaging and SaaS APIs

| Query | Finds | Next |
|---|---|---|
| `{scope} "sk_live_"` | Stripe live secret keys | validate read-only, stop |
| `{scope} "rk_live_"` | Stripe restricted keys | validate, stop |
| `{scope} "whsec_"` | Stripe webhook secrets | record, stop |
| `{scope} "SQUARE_ACCESS_TOKEN" OR "EAAA"` | Square tokens | validate, stop |
| `{scope} "PAYPAL_CLIENT_SECRET" OR "paypal" "client_secret"` | PayPal secrets | validate, stop |
| `{scope} "BRAINTREE_PRIVATE_KEY" OR "braintree" "private_key"` | Braintree keys | validate, stop |
| `{scope} "ADYEN_API_KEY" OR "AQE"` | Adyen keys | validate, stop |
| `{scope} "RAZORPAY_KEY_SECRET" OR "rzp_live_"` | Razorpay live keys | validate, stop |
| `{scope} "SG." "SENDGRID_API_KEY"` | SendGrid keys | validate scope, stop |
| `{scope} "MAILGUN_API_KEY" OR "key-" "mailgun"` | Mailgun keys | validate, stop |
| `{scope} "MAILCHIMP_API_KEY" OR "-us" "mailchimp"` | Mailchimp keys | validate, stop |
| `{scope} "POSTMARK_API_TOKEN" OR "X-Postmark-Server-Token"` | Postmark tokens | validate, stop |
| `{scope} "SPARKPOST_API_KEY" OR "AWS_SES_SECRET"` | mail provider creds | validate, stop |
| `{scope} "TWILIO_AUTH_TOKEN" OR "TWILIO_ACCOUNT_SID" "AC"` | Twilio credentials | validate, stop |
| `{scope} "SK" "twilio" "api_key_secret"` | Twilio API keys | validate, stop |
| `{scope} "xoxb-" OR "xoxp-" OR "xoxa-" OR "xoxs-"` | Slack tokens | validate, stop |
| `{scope} "hooks.slack.com/services/"` | Slack webhooks | note, do not post |
| `{scope} "discord.com/api/webhooks/" OR "DISCORD_BOT_TOKEN"` | Discord webhooks and bots | note, do not post |
| `{scope} "TELEGRAM_BOT_TOKEN" OR "api.telegram.org/bot"` | Telegram bot tokens | validate getMe, stop |
| `{scope} "OPENAI_API_KEY" OR "sk-proj-"` | OpenAI keys | validate list-models, stop |
| `{scope} "ANTHROPIC_API_KEY" OR "sk-ant-"` | Anthropic keys | validate, stop |
| `{scope} "HUGGINGFACE_TOKEN" OR "hf_" "HF_TOKEN"` | Hugging Face tokens | validate whoami, stop |
| `{scope} "PINECONE_API_KEY" OR "REPLICATE_API_TOKEN" OR "COHERE_API_KEY"` | AI vendor keys | validate, stop |
| `{scope} "DATADOG_API_KEY" OR "DD_API_KEY" OR "DD_APP_KEY"` | Datadog keys | validate, stop |
| `{scope} "NEW_RELIC" "LICENSE_KEY" OR "NRAK-"` | New Relic keys | validate, stop |
| `{scope} "SENTRY_AUTH_TOKEN" OR "sntrys_"` | Sentry tokens | validate, stop |
| `{scope} "ROLLBAR_ACCESS_TOKEN" OR "BUGSNAG_API_KEY"` | error-tracker tokens | validate, stop |
| `{scope} "PAGERDUTY" "token" OR "OPSGENIE_API_KEY"` | alerting tokens | validate, stop |
| `{scope} "ALGOLIA_ADMIN_KEY" OR "algolia" "adminKey"` | Algolia admin key | validate, stop |
| `{scope} "MAPBOX_SECRET" OR "sk.eyJ"` | Mapbox secret tokens | validate, stop |
| `{scope} "SHOPIFY_API_SECRET" OR "shpat_" OR "shpss_"` | Shopify tokens | validate, stop |
| `{scope} "ZENDESK_API_TOKEN" OR "zendesk" "api_token"` | Zendesk tokens | validate, stop |
| `{scope} "HUBSPOT" "pat-na1-" OR "HUBSPOT_API_KEY"` | HubSpot tokens | validate, stop |
| `{scope} "SALESFORCE" "client_secret" OR "SF_PASSWORD" OR "SFDC_TOKEN"` | Salesforce creds | validate, stop |
| `{scope} "JIRA_API_TOKEN" OR "ATLASSIAN_API_TOKEN" OR "ATATT3"` | Atlassian tokens | validate, stop |
| `{scope} "NOTION_TOKEN" OR "secret_" "notion"` | Notion integrations | validate, stop |
| `{scope} "LINEAR_API_KEY" OR "lin_api_"` | Linear keys | validate, stop |
| `{scope} "AIRTABLE_API_KEY" OR "pat" "airtable"` | Airtable tokens | validate, stop |
| `{scope} "OKTA_API_TOKEN" OR "okta" "SSWS"` | Okta API tokens | validate, stop |
| `{scope} "AUTH0_CLIENT_SECRET" OR "auth0" "client_secret"` | Auth0 secrets | validate, stop |
| `{scope} "FIREBASE_SERVICE_ACCOUNT" OR "firebase" "private_key"` | Firebase admin credentials | validate, stop |
| `{scope} "SUPABASE_SERVICE_ROLE_KEY" OR "service_role"` | Supabase service role (bypasses RLS) | validate, stop |
| `{scope} "MONGODB_URI" OR "mongodb+srv://"` | Mongo connection strings | reachability only, stop |
| `{scope} "postgres://" OR "postgresql://" ":@"` | Postgres URLs with creds | reachability only, stop |
| `{scope} "mysql://" OR "jdbc:mysql" "password"` | MySQL URLs | reachability only, stop |
| `{scope} "redis://" ":@" OR "REDIS_PASSWORD"` | Redis URLs | reachability only, stop |
| `{scope} "amqp://" OR "AMQP_URL" OR "RABBITMQ_PASSWORD"` | broker URLs | reachability only, stop |
| `{scope} "jdbc:sqlserver" OR "Server=" "Password="` | MSSQL strings | reachability only, stop |
| `{scope} "smtp" "SMTP_PASSWORD" OR "MAIL_PASSWORD"` | SMTP credentials | validate, stop |
| `{scope} "ftp://" ":@" OR "FTP_PASSWORD" OR "SFTP_PASSWORD"` | FTP credentials | validate, stop |
| `{scope} "LDAP_BIND_PASSWORD" OR "ldap://" "bindpw"` | LDAP bind creds | validate, stop |

### Crypto material, JWTs and app secrets

| Query | Finds | Next |
|---|---|---|
| `{scope} "BEGIN RSA PRIVATE KEY" OR "BEGIN OPENSSH PRIVATE KEY"` | private keys | identify use, stop |
| `{scope} "BEGIN EC PRIVATE KEY" OR "BEGIN PRIVATE KEY" OR "BEGIN ENCRYPTED PRIVATE KEY"` | other key formats | same |
| `{scope} extension:pem private` | PEM files | same |
| `{scope} extension:p12 OR extension:pfx OR extension:jks OR extension:keystore` | keystores | record, stop |
| `{scope} filename:id_rsa OR filename:id_ed25519` | SSH keys | same |
| `{scope} "JWT_SECRET" OR "jwtSecret" OR "jwt.secret"` | JWT signing secrets | test forging on your own token only |
| `{scope} "SECRET_KEY_BASE" OR "SECRET_KEY" filename:.env` | framework secrets | record, stop |
| `{scope} "APP_KEY=base64:"` | Laravel app key | record, stop |
| `{scope} "SESSION_SECRET" OR "COOKIE_SECRET"` | session signing secrets | record, stop |
| `{scope} "ENCRYPTION_KEY" OR "AES_KEY" OR "CRYPTO_KEY"` | symmetric keys | record, stop |
| `{scope} "client_secret" "client_id" extension:json` | OAuth app credentials | validate, stop |
| `{scope} "OAUTH_CLIENT_SECRET" OR "CLIENT_SECRET" filename:.env` | OAuth secrets | validate, stop |
| `{scope} "BASIC_AUTH" OR "Authorization: Basic"` | hard-coded basic auth | decode, validate, stop |
| `{scope} "Authorization: Bearer ey"` | hard-coded JWTs | check exp, validate, stop |
| `{scope} "eyJhbGciOi" extension:js OR extension:json` | JWTs in files | check exp, stop |
| `{scope} "api_key" OR "apikey" OR "api-key" "X-API-Key"` | generic API keys | validate against the target API |
| `{scope} "x-{brand}-key" OR "X-{brand}-Token"` | the target's own key headers | validate, stop |
| `{scope} "{domain}" "password" extension:py OR extension:rb OR extension:php` | hard-coded creds against the target | validate, stop |
| `{scope} "{domain}" "token" extension:sh OR extension:ps1` | deploy scripts with tokens | validate, stop |
| `{scope} filename:wp-config.php "DB_PASSWORD"` | WordPress config | reachability only, stop |
| `{scope} filename:config.php "db_password" OR "$dbpass"` | PHP app config | same |
| `{scope} filename:settings.py "SECRET_KEY" OR "DATABASES"` | Django settings | same |
| `{scope} filename:database.yml "password"` | Rails DB config | same |
| `{scope} filename:application.properties "password" OR "secret"` | Spring config | same |
| `{scope} filename:appsettings.json "ConnectionStrings" OR "Secret"` | .NET config | same |
| `{scope} filename:secrets.yml OR filename:secrets.json` | secrets files | same |
| `{scope} filename:.env "PASSWORD" OR "SECRET" OR "TOKEN"` | env files | same |
| `{scope} filename:.env.production OR filename:.env.prod` | production env | same |
| `{scope} filename:.htpasswd` | basic-auth hashes | note, stop |
| `{scope} filename:shadow OR filename:passwd root:` | OS credential files | note, stop |
| `{scope} filename:.bash_history OR filename:.zsh_history` | shell histories | read, stop |
| `{scope} filename:.mysql_history OR filename:.psql_history` | DB shell histories | read, stop |
| `{scope} filename:sftp-config.json OR filename:.ftpconfig` | editor SFTP creds | validate, stop |
| `{scope} filename:.dockercfg OR filename:.docker/config.json` | registry creds | validate, stop |
| `{scope} filename:.s3cfg OR filename:.boto` | S3 CLI creds | validate, stop |
| `{scope} filename:wp-config.php.bak OR filename:config.php.bak` | config backups | read, stop |
| `{scope} filename:vim_settings.xml` | IntelliJ pasted secrets ($2,400 pattern) | read, stop |
| `{scope} filename:.idea/dataSources.xml OR filename:.idea/workspace.xml` | JetBrains data sources | read, stop |
| `{scope} filename:Podfile "github.com" OR "https://" "@"` | mobile deps with creds ($1,500 pattern) | validate, stop |
| `{scope} filename:build.gradle OR filename:gradle.properties "password" OR "token"` | Android build secrets | validate, stop |
| `{scope} filename:local.properties "sdk" "password"` | Android local props | read, stop |
| `{scope} filename:Info.plist "ApiKey" OR "SecretKey"` | iOS plist keys | validate, stop |
| `{scope} filename:strings.xml "api_key" OR "secret"` | Android resources | validate, stop |
| `{scope} filename:postman_collection.json OR filename:postman_environment.json` | Postman exports with tokens | read, validate |
| `{scope} filename:insomnia.json OR filename:*.http "Authorization"` | REST client files | read, validate |
| `{scope} filename:.env.example "KEY=" -"your"` | example env that holds real values | read, validate |
| `{scope} "internal" "{domain}" extension:md OR extension:txt` | internal docs in repos | read hostnames |
| `{scope} "10." "192.168." "172.16." "password"` | internal IP and creds in code | record hosts, stop |
| `{scope} "TODO" "remove" "password" OR "hack" "token"` | developer notes next to secrets | read, validate |

### Sourcegraph and commit-history patterns

| Query | Finds | Next |
|---|---|---|
| `"{domain}" type:commit message:"remove" (password OR secret OR key OR token)` | commits that removed secrets | open diff, validate old value |
| `"{domain}" type:commit message:"oops" OR message:"accident" OR message:"wip"` | sloppy commits (often with secrets) | open diff |
| `repo:^github\.com/{brand}/ type:diff select:commit.diff.removed AKIA` | AWS keys removed from history | validate, stop |
| `repo:^github\.com/{brand}/ type:diff select:commit.diff.removed "BEGIN RSA PRIVATE KEY"` | removed private keys | validate, stop |
| `"{domain}" file:\.(env\|ini\|cfg\|conf)$ patterntype:regexp` | config files mentioning the domain | read, validate |
| `"{domain}" lang:yaml (password OR secret OR token) patterntype:keyword` | YAML configs | read, validate |
| `"{domain}" file:docker-compose` | compose files with env | read, validate |
| `"{domain}" file:\.(sh\|bash\|zsh)$ (curl OR wget) Authorization` | scripts calling the API with tokens | validate, stop |
| `"{domain}" file:(Jenkinsfile\|\.gitlab-ci\.yml\|\.travis\.yml)` | CI files naming internal hosts | read, record hosts |
| `"{domain}" file:\.ipynb (token OR password OR key)` | notebooks with outputs holding secrets | read, validate |
| `"{domain}" file:\.(log\|out)$` | committed logs | read, validate |
| `"{domain}" file:(Dockerfile\|\.dockerignore) ENV` | baked env | read, validate |
| `"{domain}" lang:Markdown (internal OR confidential OR "do not share")` | internal docs in repos | read |
| `"{domain}" file:(README\|runbook\|oncall)` | runbooks with hostnames and access steps | record |
| `context:global "X-{brand}-" (key OR token OR secret)` | the target's custom headers with values | validate, stop |
| `context:global "{brand}" "client_secret"` | OAuth secrets by brand | validate, stop |
| `context:global "{brand}.internal" OR "{brand}.corp" OR "{brand}-internal"` | internal TLD/host references | record hosts |
| `context:global "@{domain}" (password OR passwd) patterntype:regexp` | employee email with password nearby | validate, stop |
| `context:global "{domain}" file:\.pem$` | key files that mention the domain | identify, stop |

### Advanced: low-noise secret patterns

Always add `{scope}`. Prefer a key format plus a context word on the same file;
the bare format returns test keys. Lines marked "regex" need regex mode
(GitHub `/…/`, Sourcegraph `patterntype:regexp`).

| Query | Finds | Next |
|---|---|---|
| `{scope} path:.env "DB_PASSWORD=" -"DB_PASSWORD=secret" -"DB_PASSWORD=password" -"DB_PASSWORD=root"` | env files with non-placeholder DB password | validate reachability, stop |
| `{scope} filename:.env "AWS_SECRET_ACCESS_KEY=" "AWS_ACCESS_KEY_ID=AKIA"` | env AWS pairs | sts get-caller-identity, stop |
| `{scope} filename:.env.production OR filename:.env.prod "SECRET" OR "TOKEN" OR "PASSWORD"` | production env | validate, stop |
| `{scope} filename:application.yml "datasource" "password:" -"password: ${"` | Spring config with literal password | validate, stop |
| `{scope} filename:application.properties "spring.datasource.password=" -"=${"` | same, properties form | validate, stop |
| `{scope} filename:config.json "mongodb://" OR "postgres://" OR "mysql://" "@"` | DB URLs with creds | validate, stop |
| `{scope} filename:database.yml "production:" "password:" -"<%="` | Rails prod DB creds | validate, stop |
| `{scope} filename:wp-config.php "DB_PASSWORD" -"database_password_here"` | WordPress config | validate, stop |
| `{scope} filename:settings.py "SECRET_KEY" "DATABASES" -"os.environ"` | Django hard-coded secrets | record, stop |
| `{scope} filename:appsettings.json "ConnectionStrings" "Password=" -"{"` | .NET connection strings | validate, stop |
| `{scope} filename:secrets.yaml OR filename:secret.yaml "kind: Secret" "data:"` | K8s Secret manifests | base64-decode one value to classify, stop |
| `{scope} path:k8s OR path:helm OR path:charts "env:" "value:" ("PASSWORD" OR "TOKEN" OR "SECRET")` | manifests with plaintext env | validate, stop |
| `{scope} filename:values.yaml "password:" OR "secretKey:" OR "apiKey:" -"changeme"` | Helm values with creds | validate, stop |
| `{scope} filename:docker-compose.yml "MYSQL_ROOT_PASSWORD" OR "POSTGRES_PASSWORD" OR "REDIS_PASSWORD"` | compose DB passwords | validate, stop |
| `{scope} filename:Dockerfile "ARG" ("TOKEN" OR "SECRET" OR "PASSWORD") "ENV"` | build-arg and ENV secrets | validate, stop |
| `{scope} path:.github/workflows ("secrets." NOT "secrets.GITHUB_TOKEN") "curl" "Authorization"` | workflow tokens echoed in steps | record, stop |
| `{scope} path:.github/workflows "pull_request_target" "actions/checkout" "head.sha"` | pwn-request workflow pattern | report as CI issue, stop |
| `{scope} filename:.travis.yml "secure:" OR "api_key:" OR "password:"` | Travis config secrets | validate, stop |
| `{scope} filename:.circleci/config.yml "AWS_SECRET" OR "docker login -p" OR "password"` | CircleCI inline creds | validate, stop |
| `{scope} filename:.gitlab-ci.yml "docker login" "-p" OR "CI_JOB_TOKEN" "curl"` | GitLab CI creds | validate, stop |
| `{scope} filename:Jenkinsfile "withCredentials" OR "credentialsId" "password" -"credentials("` | Jenkins creds inline | validate, stop |
| `{scope} filename:bitbucket-pipelines.yml "$" "password" OR "token" "curl -u"` | Bitbucket pipeline creds | validate, stop |
| `{scope} filename:.npmrc "_authToken=" -"${NPM_TOKEN}"` | npm tokens | npm whoami, stop |
| `{scope} filename:.pypirc "password:" OR "pypi-AgEIcHlwaS5vcmc"` | PyPI tokens | validate scope, stop |
| `{scope} filename:.dockercfg OR filename:config.json "auths" "auth":` | Docker registry auth | decode username only, stop |
| `{scope} filename:settings.xml "<password>" "<server>" -"${"` | Maven repo creds | validate, stop |
| `{scope} filename:gradle.properties "password" OR "signing.key" OR "ossrh"` | Gradle signing and repo creds | validate, stop |
| `{scope} filename:terraform.tfvars OR filename:*.auto.tfvars "password" OR "secret" OR "token"` | Terraform variables | validate, stop |
| `{scope} filename:terraform.tfstate "access_key" OR "secret_key" OR "password"` | state with secrets | validate, stop |
| `{scope} filename:*.tf "access_key" "secret_key" -"var." -"data."` | hard-coded provider creds | validate, stop |
| `{scope} filename:ansible.cfg OR path:group_vars OR filename:vault.yml "password" -"$ANSIBLE_VAULT"` | Ansible plaintext secrets | validate, stop |
| `{scope} "$ANSIBLE_VAULT;1.1;AES256"` | Ansible vault blobs | note, offline crack only if in scope, stop |
| `{scope} filename:*.ovpn "auth-user-pass" OR "<key>"` | VPN profiles with keys | record, stop |
| `{scope} filename:id_rsa OR filename:id_ed25519 "BEGIN OPENSSH PRIVATE KEY"` | SSH keys | identify host via known_hosts nearby, stop |
| `{scope} filename:.htpasswd OR filename:htpasswd ":$apr1$" OR ":{SHA}"` | Apache password hashes | record, stop |
| `{scope} filename:shadow OR filename:passwd "root:" ":$6$" OR ":$y$"` | system hashes | record, stop |
| `{scope} filename:google-services.json "current_key" "mobilesdk_app_id"` | Android Firebase config | test key restrictions, stop |
| `{scope} filename:GoogleService-Info.plist "API_KEY" "GCM_SENDER_ID"` | iOS Firebase config | same |
| `{scope} filename:*.postman_environment.json OR filename:*.postman_collection.json "token" OR "password" OR "secret"` | Postman env and collection files | validate, stop |
| `{scope} "x-api-key" OR "X-Auth-Token" OR "Authorization: Bearer" filename:*.http OR filename:*.rest` | REST client files with tokens | validate, stop |
| `{scope} filename:*.har "Authorization" OR "Set-Cookie" OR "access_token"` | HAR with sessions | check expiry, stop |
| `{scope} filename:.bash_history OR filename:.zsh_history "export" OR "curl -u" OR "mysql -p"` | committed shell history | read, stop |
| `{scope} filename:*.sql "INSERT INTO" ("users" OR "accounts") "@{domain}"` | dumps with employee rows | row count only, stop |
| `{scope} filename:*.csv "@{domain}" ("password" OR "hash" OR "token")` | credentialed exports | header only, stop |
| `{scope} filename:serviceAccountKey.json OR filename:firebase-adminsdk "private_key"` | Firebase Admin SDK keys | validate read-only, stop |
| `{scope} filename:kubeconfig OR filename:.kube/config "client-key-data" OR "token:"` | kubeconfig creds | identify cluster, stop |
| `{scope} filename:credentials.json OR filename:token.json "refresh_token" "client_secret"` | Google OAuth user tokens | validate once, stop |
| `{scope} ("sk-ant-api03-" OR "sk-proj-" OR "gsk_" OR "hf_" OR "r8_") -"example"` | LLM provider keys | validate once, stop |
| `{scope} ("AKIA" OR "ASIA") /[A-Za-z0-9\/+=]{40}/ regex` | AWS ID with adjacent secret | sts, stop |
| `{scope} /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/ regex` | SendGrid keys | scope check, stop |
| `{scope} /xox[baprs]-[0-9A-Za-z-]{10,}/ regex` | Slack tokens | auth.test once, stop |
| `{scope} /sk_live_[0-9a-zA-Z]{24,}/ regex` | Stripe live secrets | validate read-only, stop |
| `{scope} /(ghp\|gho\|ghs\|ghu)_[A-Za-z0-9]{36}/ regex` | GitHub tokens | validate scope, stop |
| `{scope} /glpat-[0-9A-Za-z_-]{20}/ regex` | GitLab PATs | validate, stop |
| `{scope} /SK[0-9a-f]{32}/ "twilio" regex` | Twilio API key SIDs | pair with secret, stop |
| `{scope} /[0-9a-f]{32}-us[0-9]{1,2}/ regex` | Mailchimp keys | validate, stop |
| `{scope} /AIza[0-9A-Za-z_-]{35}/ regex` | Google API keys | restriction test, stop |
| `{scope} /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/ regex` | Slack webhooks | report, never post |
| `{scope} /https:\/\/[a-z0-9]+@o[0-9]+\.ingest\.sentry\.io\/[0-9]+/ regex` | Sentry DSNs | note, low severity unless abusable |
| `{scope} /\.(internal\|corp\|intra\|local)\.{domain}/ regex` | internal hostnames | record hosts, stop |
| `{scope} "intranet.{domain}" OR "vpn.{domain}" OR "jenkins.{domain}" OR "jira.{domain}"` | internal tooling hosts | record, probe in scope |
| `{scope} ".internal.{domain}" OR ".corp.{domain}" OR ".prod.{domain}" OR ".stg.{domain}"` | environment hosts | record, stop |

### Advanced: Sourcegraph regex and removed-secret hunting

Run with `sg()`; add `patterntype:regexp` where regex is used. `type:diff
select:commit.diff.removed` finds secrets that were committed then deleted.

| Query | Finds | Next |
|---|---|---|
| `context:global repo:^github\.com/{brand}/ type:diff select:commit.diff.removed (password\|secret\|token)\s*[:=]\s*['"][^'"]{12,}` | removed credential assignments | validate old value, stop |
| `context:global repo:^github\.com/{brand}/ type:diff select:commit.diff.removed ghp_ OR glpat- OR xox[bp]-` | removed Git/Slack tokens | validate, stop |
| `context:global repo:^github\.com/{brand}/ type:diff select:commit.diff.removed -----BEGIN` | removed private keys | validate, stop |
| `context:global repo:^github\.com/{brand}/ type:commit message:(secret OR token OR credential OR "api key" OR leak OR rotate)` | commits about secrets | open diff, stop |
| `context:global repo:^github\.com/{brand}/ type:commit message:(revert OR "remove .env" OR "delete .env" OR "oops")` | accidental commits | open diff, stop |
| `context:global file:\.env$ "{domain}" -file:example -file:sample -file:template patterntype:regexp` | real env files naming the domain | validate, stop |
| `context:global file:(^\|/)\.env\.(prod\|production\|staging)$ "{brand}"` | environment-specific env | validate, stop |
| `context:global "{domain}" file:\.(tfvars\|tfstate)$ patterntype:regexp` | Terraform with the domain | validate, stop |
| `context:global "{domain}" file:\.(kubeconfig\|kube/config)$ patterntype:regexp` | kubeconfigs | record cluster, stop |
| `context:global "{domain}" file:(secrets?\|credentials?)\.(ya?ml\|json)$ patterntype:regexp` | secrets files | validate, stop |
| `context:global "\.{domain}" lang:Go (NewClient OR http\.Get) Authorization patterntype:regexp` | hard-coded API calls with auth | validate, stop |
| `context:global "{domain}" lang:Python (requests\.(get\|post)) (headers\|auth) patterntype:regexp` | scripts calling the API with creds | validate, stop |
| `context:global "{domain}" lang:Shell (curl\|wget).*(-u\|--user\|-H ['"]Authorization) patterntype:regexp` | shell calls with creds | validate, stop |
| `context:global "{domain}" file:\.(pem\|key\|p12)$ -file:test patterntype:regexp` | key files tied to the domain | identify, stop |
| `context:global "{brand}" "jdbc:" (password OR pwd) -file:test patterntype:regexp` | JDBC URLs with creds | validate, stop |
| `context:global "smtp.{domain}" OR "mail.{domain}" (password OR smtp_pass) patterntype:regexp` | SMTP creds for the mail host | validate login only if in scope, stop |
| `context:global "{domain}" lang:Markdown ("ssh " OR "psql " OR "mysql -h ") patterntype:regexp` | runbooks with internal hosts and commands | record hosts, stop |
| `context:global "ldap://" OR "ldaps://" "{domain}" (bind OR password) patterntype:regexp` | LDAP bind creds | validate, stop |
| `context:global "{domain}" file:\.(ipynb\|rmd)$ (api_key OR secret OR token) patterntype:regexp` | notebooks with secrets | validate, stop |
| `context:global repo:^github\.com/[^/]+/[^/]*{brand} -repo:^github\.com/{brand}/ "{domain}" (password OR secret)` | forks and third-party repos mentioning the target | validate, stop |

## 3. Shodan, Censys and FOFA

Scope everything: `org:"{org}"`, `ssl:"{domain}"`, `ssl.cert.subject.cn:"{domain}"`,
`hostname:"{domain}"`, or a proven `net:`/`asn:`. Without a scope these return
random third parties. `count` first (free), then one page; spend credits sparingly.
Shodan examples append a scope: `<query> ssl:"{domain}"`.

### Shodan: scoping and discovery

| Query | Finds | Next |
|---|---|---|
| `ssl:"{domain}" -tag:cdn` | cert-matching hosts not behind a CDN | origin candidates, test with `--resolve` |
| `ssl.cert.subject.o:"{org}"` | hosts whose cert O= is the organisation | map the org's assets |
| `ssl.cert.issuer.cn:"{brand}" OR ssl.cert.issuer.o:"{org}"` | internal-CA certs | record hosts |
| `ssl.cert.subject.cn:"*.{domain}" http.status:200` | wildcard cert hosts serving | probe |
| `org:"{org}" -tag:cdn port:22,3389,5900` | exposed remote access | version, stop |
| `org:"{org}" has_vuln:true` | version-matched CVEs | cve_queue, verify live |
| `ssl:"{domain}" http.title:"Index of /"` | listings on cert-matched hosts | list, stop |
| `ssl:"{domain}" http.status:401` | auth-gated services | record, try documented defaults only if in scope |
| `ssl:"{domain}" http.html:"{brand}" -http.title:"{brand}"` | non-brand-titled hosts serving brand content | probe |
| `http.favicon.hash:<mmh3> -org:"{org}"` | origin servers outside the CDN/org | test with `--resolve` |
| `http.html_hash:<hash of homepage>` | origin copies of the same page | same |
| `http.title:"{brand}" -org:"{org}"` | clones and origin servers | verify ownership |
| `http.html:"{brand}" http.component:"{tech}"` | brand pages by stack | probe |
| `http.headers_hash:<hash>` | identical response headers | origin pivot |
| `hostname:"{domain}" port:8080,8443,8000,9000` | non-standard web ports | probe |

### Shodan: exposed services by product

Append `ssl:"{domain}"` or `org:"{org}"` to each.

| Query | Finds | Next |
|---|---|---|
| `"X-Jenkins" http.status:200` | Jenkins by header (version in `X-Jenkins`) | version to CVE |
| `http.favicon.hash:81586312` | Jenkins by favicon | same |
| `"cluster_name" "elasticsearch" port:9200` | Elasticsearch banner | same |
| `http.title:"Alertmanager"` | Alertmanager | read |
| `http.title:"Argo CD"` | Argo CD | anonymous apps |
| `http.title:"Airflow - DAGs"` | Airflow | anonymous |
| `http.title:"Kubernetes Dashboard"` | k8s dashboard | skip-login check |
| `"Docker-Distribution-Api-Version" http.status:200` | Docker registry | `/v2/_catalog` |
| `port:2379 product:"etcd"` | etcd | `/version`, stop |
| `product:"Consul" port:8500` | Consul | `/v1/catalog/services` |
| `http.title:"Vault" port:8200` | Vault | seal state |
| `"MongoDB Server Information" port:27017 -authentication` | Mongo without auth | confirm banner, stop |
| `"redis_version" -"NOAUTH"` | Redis without auth | stop |
| `product:"CouchDB" port:5984` | CouchDB | `/_all_dbs` count |
| `port:5432 product:"PostgreSQL"` | PostgreSQL | note, stop |
| `port:3306 product:"MySQL"` | MySQL | note, stop |
| `port:1433 product:"Microsoft SQL Server"` | MSSQL | note, stop |
| `port:9042 product:"Cassandra"` | Cassandra | note, stop |
| `port:11211 product:"Memcached"` | Memcached | note, stop |
| `product:"RabbitMQ" port:15672` | RabbitMQ management | default guest check |
| `product:"Kafka" port:9092` | Kafka broker | note, stop |
| `product:"Apache ZooKeeper" port:2181` | ZooKeeper | `ruok`/`stat` only |
| `product:"ActiveMQ" port:8161` | ActiveMQ console | version to CVE |
| `http.title:"Adminer"` | Adminer | note |
| `http.title:"pgAdmin"` | pgAdmin | note |
| `"Set-Cookie: mongo-express="` | Mongo Express | default creds documented |
| `http.title:"Jupyter" OR http.title:"JupyterLab"` | Jupyter | no-token RCE class: report, stop |
| `http.title:"Portainer"` | Portainer | setup state |
| `http.title:"Rancher"` | Rancher | version |
| `http.title:"Traefik"` | Traefik dashboard | read routes |
| `http.title:"Nexus Repository Manager"` | Nexus | anonymous repos |
| `http.title:"Artifactory"` | Artifactory | anonymous repos |
| `http.title:"SonarQube"` | SonarQube | anonymous projects |
| `http.title:"GitLab"` | GitLab | public projects, registration |
| `http.title:"Gitea" OR http.html:"Powered by Gitea"` | Gitea | public repos |
| `http.title:"TeamCity"` | TeamCity | guest login |
| `http.title:"Bamboo"` | Bamboo | anonymous |
| `http.title:"Gerrit Code Review"` | Gerrit | public changes |
| `http.title:"Sentry"` | Sentry | anonymous |
| `http.title:"Metabase"` | Metabase | setup/public |
| `http.title:"Graylog Web Interface"` | Graylog | read |
| `http.title:"Zabbix"` | Zabbix | guest |
| `http.title:"Rundeck"` | Rundeck | version |
| `http.title:"GraphQL Playground" OR http.title:"GraphiQL"` | GraphQL consoles | introspection |
| `http.title:"Index of /" http.html:".git"` | listing with git | git-dumper |
| `http.title:"Index of /" http.html:".env"` | listing with env | read, stop |
| `http.title:"Index of /" http.html:"backup"` | backup listings | HEAD only |
| `http.html:"phpinfo()"` | phpinfo pages | read env |
| `http.title:"MinIO Console"` | MinIO | note |
| `http.title:"Mailpit" OR http.title:"MailHog"` | dev mail catcher | read, stop |
| `http.title:"Keycloak"` | Keycloak | realms, registration |
| `http.title:"Nginx Proxy Manager"` | NPM admin | default creds documented |
| `http.title:"Webmin" port:10000` | Webmin | version |
| `http.title:"Selenium Grid" OR "/wd/hub"` | Selenium Grid | note |
| `http.title:"Weave Scope"` | Weave Scope | container shell: report, stop |
| `http.title:"Spark Master" OR http.title:"Hadoop" OR http.title:"YARN"` | big-data UIs | note |
| `http.title:"Apache Solr" OR http.title:"Solr Admin"` | Solr | cores |
| `http.title:"Kong Manager"` | Kong admin | read routes |
| `http.title:"Harbor"` | Harbor registry | public projects |
| `http.title:"Veeam" OR http.title:"Veritas"` | backup consoles | version |
| `http.title:"Jamf Pro" OR http.title:"Ivanti" OR http.title:"MobileIron"` | MDM consoles | version |
| `http.title:"Outlook" "X-OWA-Version"` | Exchange OWA | version to CVE |
| `http.title:"Citrix Gateway" OR http.title:"NetScaler"` | Citrix | version to CVE |
| `http.title:"Pulse Connect Secure" OR http.title:"GlobalProtect Portal"` | VPN portals | version to CVE |
| `http.html:"FortiGate" OR http.title:"FortiGate"` | Fortinet | version to CVE |
| `http.title:"SonicWall" OR http.title:"Cisco ASA"` | firewall portals | version to CVE |
| `port:445 "Authentication: disabled"` | SMB without auth | note, stop |
| `port:21 "230 Login successful"` | anonymous FTP | list top level only |
| `port:5900 "authentication disabled"` | VNC without auth | note, stop |
| `port:3389 "Remote Desktop"` | RDP exposed | note |
| `port:9100 OR port:631 http.title:"Printer"` | printers | note |
| `port:1883 "MQTT Connection Code: 0"` | open MQTT | read topics count, stop |
| `port:5672 OR port:5671 product:"AMQP"` | AMQP broker | note |

### Censys

| Query | Finds | Next |
|---|---|---|
| `services.tls.certificates.leaf_data.subject.common_name: "{domain}"` | hosts with the target's cert | origin and forgotten hosts |
| `services.tls.certificates.leaf_data.names: "{domain}"` | cert SAN match | same |
| `services.tls.certificates.leaf_data.subject.organization: "{org}"` | org cert | map assets |
| `autonomous_system.name: "{org}"` | org-owned ASN | map ranges |
| `services.http.response.html_title: "Dashboard [Jenkins]" and autonomous_system.name: "{org}"` | Jenkins in org ASN | anonymous check |
| `services.http.response.html_title: "Index of /" and services.tls.certificates.leaf_data.names: "{domain}"` | listings on cert hosts | list, stop |
| `services.http.response.favicons.md5_hash: "<md5>"` | favicon pivot (Censys uses MD5) | origin hosts |
| `services.http.response.body: "{brand}" and not autonomous_system.name: "{org}"` | brand pages elsewhere | clones, origins |
| `services.service_name: "ELASTICSEARCH" and autonomous_system.name: "{org}"` | exposed Elasticsearch | count only |
| `services.service_name: "MONGODB" and autonomous_system.name: "{org}"` | exposed Mongo | note |
| `services.port: 2375 and autonomous_system.name: "{org}"` | Docker API | `/version` |
| `services.software.product: "Jenkins" and services.tls.certificates.leaf_data.names: "{domain}"` | Jenkins by software | version |

### FOFA and ZoomEye

| Query | Finds | Next |
|---|---|---|
| `domain="{domain}"` | hosts and subdomains FOFA knows | record |
| `cert="{domain}"` | certificate match | origin and forgotten hosts |
| `cert.subject.org="{org}"` | org certificate | map assets |
| `org="{org}"` | org-owned IPs | map assets |
| `host="{domain}" && title="Index of /"` | listings | list, stop |
| `host="{domain}" && (title="Dashboard [Jenkins]" \|\| title="Grafana" \|\| title="Kibana")` | ops dashboards | check auth |
| `host="{domain}" && body="phpinfo()"` | phpinfo | read env |
| `host="{domain}" && body=".git/config"` | git exposure hints | probe `/.git/HEAD` |
| `host="{domain}" && header="X-Jenkins"` | Jenkins | version |
| `host="{domain}" && port="9200"` | Elasticsearch | count only |
| `host="{domain}" && status_code="401"` | auth-gated hosts | record |
| `icon_hash="<mmh3>" && cert!="{domain}"` | origin by favicon outside the cert | `--resolve` test |
| `title="{brand}" && country!="<home country>"` | brand clones and mirrors | verify ownership |
| ZoomEye `hostname:"{domain}"` / `ssl:"{domain}"` / `app:"Jenkins" +hostname:"{domain}"` | ZoomEye equivalents | record |

### Advanced: Shodan certificate, hash and vuln pivots

Counts first (`shodan count`), then one page. Anchor each on `ssl:"{domain}"`
or `org:"{org}"`; where the row has no anchor, add one.

| Query | Finds | Next |
|---|---|---|
| `ssl.cert.subject.cn:"{domain}" -hostname:"{domain}"` | hosts presenting the cert with no matching hostname (origin, forgotten) | `--resolve` test, record |
| `ssl.cert.subject.cn:"{domain}" http.status:200 -http.title:"{brand}"` | cert-matched hosts serving something else (admin tools, defaults) | probe, record |
| `ssl.cert.issuer.cn:"{brand}" OR ssl.cert.issuer.o:"{org}" -ssl.cert.subject.cn:"{domain}"` | internal-CA certs naming other hosts | record SANs, stop |
| `ssl.cert.subject.cn:"{domain}" ssl.cert.expired:true` | expired-cert hosts (neglected) | probe, record |
| `ssl.cert.subject.cn:"{domain}" ssl.version:sslv3,tlsv1,tlsv1.1` | legacy TLS on target hosts | note, low value alone |
| `ssl.cert.fingerprint:<sha1>` | every host serving one cert (shared origin) | record, stop |
| `ssl.jarm:<fingerprint> org:"{org}"` | hosts with the same TLS stack as a known server | classify, stop |
| `ssl:"{domain}" ssl.cert.subject.cn:"localhost" OR ssl.cert.subject.cn:"*.local"` | default or dev certs on cert-matched hosts | probe, record |
| `http.html_hash:<hash> -ssl:"{domain}"` | unprotected origins serving the same HTML | verify ownership, `--resolve` |
| `http.headers_hash:<hash> -org:"{org}"` | servers with identical header set outside the org | verify ownership |
| `http.favicon.hash:<mmh3> ssl:"{domain}"` | other cert-matched hosts with the same app | record |
| `http.component:"Spring Boot" ssl:"{domain}" http.title:"Whitelabel Error Page"` | Spring apps (actuator candidates) | probe `/actuator`, stop |
| `http.component:"Jenkins" org:"{org}" -http.title:"Sign in"` | Jenkins past the login page | read, stop |
| `http.component:"Grafana" ssl:"{domain}"` | Grafana instances | anonymous check, stop |
| `http.component:"Kibana" OR http.title:"Kibana" org:"{org}" -http.status:401` | Kibana without basic auth | read, stop |
| `http.title:"Dashboard [Jenkins]" org:"{org}"` | Jenkins dashboard open | read, stop |
| `http.title:"Argo CD" ssl:"{domain}" -http.status:401` | Argo CD | anonymous apps, stop |
| `http.title:"Jupyter Notebook" OR http.title:"JupyterLab" org:"{org}" -http.status:403` | Jupyter without token | report, no execution |
| `http.title:"MLflow" OR http.title:"Kubeflow Central Dashboard" org:"{org}"` | ML platforms | note, stop |
| `http.title:"Consul by HashiCorp" OR http.title:"Nomad" org:"{org}"` | HashiCorp UIs | read, stop |
| `http.title:"Prometheus Time Series Collection and Processing Server" org:"{org}"` | Prometheus | read targets, stop |
| `http.title:"RabbitMQ Management" org:"{org}"` | RabbitMQ UI | guest login check, stop |
| `http.title:"Grafana" "Set-Cookie: grafana_session" ssl:"{domain}"` | Grafana login pages | version, stop |
| `http.html:"actuator" http.html:"_links" ssl:"{domain}"` | Actuator index in body | probe `/env`, stop |
| `"X-Powered-By: Express" http.title:"Error" ssl:"{domain}"` | Express error pages | note, stop |
| `http.title:"Swagger UI" OR http.title:"ReDoc" ssl:"{domain}"` | API consoles | pull spec, stop |
| `http.html:"graphql" http.html:"introspection" ssl:"{domain}"` | GraphQL consoles | introspection, stop |
| `"Docker Registry" http.title:"" port:5000 org:"{org}"` | open registries | catalog, stop |
| `port:2375 "Docker" org:"{org}"` | Docker API without TLS | `/version` GET only, stop |
| `port:6443 OR port:10250 "kubelet" org:"{org}"` | Kubernetes API and kubelet | anonymous GET only, stop |
| `port:2379 "etcd" org:"{org}"` | etcd | `/version`, stop |
| `port:6379 "redis_version" org:"{org}"` | Redis banner | `INFO` count only, stop |
| `port:27017 "mongodb" -"authentication" org:"{org}"` | Mongo without auth hints | count only, stop |
| `port:9200 "You Know, for Search" org:"{org}"` | Elasticsearch | count only, stop |
| `port:5984 "couchdb" org:"{org}"` | CouchDB | `/_all_dbs` count only, stop |
| `port:11211 "STAT pid" org:"{org}"` | memcached | note, stop |
| `port:9092 OR port:2181 "kafka" OR "zookeeper" org:"{org}"` | Kafka/ZooKeeper | note, stop |
| `port:445 OR port:139 "SMB Status: Authentication: disabled" org:"{org}"` | anonymous SMB | list share names, stop |
| `port:21 "230 Anonymous" org:"{org}"` | anonymous FTP | list, stop |
| `port:161 "public" org:"{org}"` | default SNMP community | note, stop |
| `vuln:CVE-2021-44228 org:"{org}"` | Log4Shell-flagged hosts | verify with a benign check, stop |
| `vuln:CVE-2023-22515 OR vuln:CVE-2023-22518 ssl:"{domain}"` | Confluence setup-bypass | version confirm, stop |
| `vuln:CVE-2024-3400 OR vuln:CVE-2024-21887 org:"{org}"` | PAN-OS/Ivanti | version confirm, stop |
| `has_vuln:true http.title:"{brand}" -org:"{org}"` | vulnerable hosts that look like the brand | verify ownership |
| `product:"nginx" "Server: nginx/1.1" ssl:"{domain}"` | ancient nginx | CVE map, stop |
| `"X-Jenkins-Session" OR "X-Hudson" org:"{org}"` | Jenkins via headers | version, stop |

### Advanced: Censys

| Query | Finds | Next |
|---|---|---|
| `services.tls.certificates.leaf_data.names: "{domain}" and not services.tls.certificates.leaf_data.names: "www.{domain}"` | hosts with non-www SAN sets | record |
| `services.tls.certificates.leaf_data.subject.common_name: "{domain}" and labels: "login-page"` | login pages on cert hosts | note, stop |
| `services.tls.certificates.leaf_data.names: "{domain}" and services.http.response.status_code: 401` | auth-gated hosts | record |
| `services.tls.certificates.leaf_data.issuer.common_name: "{brand}" and not services.tls.certificates.leaf_data.names: "{domain}"` | internal-CA hosts | record SANs |
| `services.tls.certificates.leaf_data.names: "{domain}" and services.http.response.html_title: {"Jenkins","Grafana","Kibana","Argo CD","Airflow","phpMyAdmin"}` | ops tooling on cert hosts | check auth, stop |
| `autonomous_system.name: "{org}" and services.http.response.html_title: "Swagger UI"` | API consoles in org ASN | pull spec |
| `autonomous_system.name: "{org}" and services.http.response.html_title: "Jupyter Notebook"` | Jupyter in org ASN | report, no execution |
| `autonomous_system.name: "{org}" and services.http.response.body: "actuator/health"` | Spring Actuator | probe, stop |
| `autonomous_system.name: "{org}" and services.http.response.headers.x_powered_by: "PHP/5"` | EOL PHP | CVE map, stop |
| `autonomous_system.name: "{org}" and labels: "open-dir"` | open directory hosts | list, stop |
| `autonomous_system.name: "{org}" and labels: {"database","remote-access"}` | databases and remote access | count only |
| `services.http.response.html_hash: "<sha1>" and not autonomous_system.name: "{org}"` | origin copies | verify ownership |
| `services.http.response.headers.server: "Jetty" and services.tls.certificates.leaf_data.names: "{domain}"` | Jetty-served cert hosts | version, stop |
| `services.service_name: "REDIS" and autonomous_system.name: "{org}"` | exposed Redis | count only |
| `services.service_name: "KUBERNETES" and autonomous_system.name: "{org}"` | exposed Kubernetes API | GET only, stop |
| `services.port: {9200,5601,3000,8080,8500} and services.tls.certificates.leaf_data.names: "{domain}"` | ops ports on cert hosts | probe, stop |
| `services.jarm.fingerprint: "<jarm>" and autonomous_system.name: "{org}"` | same TLS stack | classify |
| `services.http.response.favicons.md5_hash: "<md5>" and services.tls.certificates.leaf_data.names: "{domain}"` | same-app hosts | record |
| `web_entity.instances.hostname: "*.{domain}" and web_entity.instances.port: 8443` | web properties on odd ports | probe |

### Advanced: FOFA and ZoomEye

| Query | Finds | Next |
|---|---|---|
| `cert="{domain}" && is_domain=false` | cert-matched raw IPs (origins) | `--resolve`, record |
| `cert="{domain}" && header!="cloudflare" && header!="akamai"` | cert hosts outside CDNs | origin candidates |
| `cert.issuer="{brand}" \|\| cert.subject.org="{org}"` | internal CA and org certs | record |
| `icon_hash="<mmh3>" && cert="{domain}"` | same-app hosts on the cert | record |
| `icon_hash="<mmh3>" && cert!="{domain}" && org!="{org}"` | clones/origins outside | verify ownership |
| `body="{brand}" && title!="{brand}" && is_domain=false` | brand pages on bare IPs | probe |
| `domain="{domain}" && (title="Swagger UI" \|\| title="GraphiQL" \|\| title="ReDoc")` | API consoles | pull spec |
| `domain="{domain}" && (title="Jenkins" \|\| title="Argo CD" \|\| title="Airflow" \|\| title="Consul")` | DevOps tooling | check auth |
| `domain="{domain}" && (title="Grafana" \|\| title="Kibana" \|\| title="Prometheus")` | monitoring | check auth |
| `domain="{domain}" && title="Jupyter" && status_code="200"` | Jupyter open | report, stop |
| `domain="{domain}" && body="actuator" && body="_links"` | Actuator index | probe `/env`, stop |
| `domain="{domain}" && body="phpinfo()" && status_code="200"` | live phpinfo | read, stop |
| `domain="{domain}" && body="Index of /" && body="Parent Directory"` | open listings | list, stop |
| `domain="{domain}" && body=".env" && body="DB_PASSWORD"` | env content in pages | verify, stop |
| `domain="{domain}" && header="Set-Cookie: JSESSIONID" && title="Error"` | Java error pages | version, stop |
| `domain="{domain}" && protocol="redis" \|\| protocol="mongodb" \|\| protocol="elastic"` | datastores | count only |
| `ip="<proven cidr>" && port="2375" \|\| port="6443" \|\| port="10250"` | container APIs in proven ranges | GET only, stop |
| `asn="<AS number>" && (port="3389" \|\| port="5900" \|\| port="23")` | remote access in org ASN | note, stop |
| `host="{domain}" && after="2024-01-01" && status_code="200"` | recently seen hosts | probe |
| ZoomEye `ssl.cert.subject.cn:"{domain}" +app:"Spring Boot"` | Spring apps by cert | probe, stop |
| ZoomEye `hostname:"{domain}" +title:"Index of"` | listings | list, stop |
| ZoomEye `cidr:<proven range> +service:"redis"` | Redis in proven range | count only |

## 4. Wayback, urlscan, OTX and Common Crawl

Historical URL stores hold removed files, old API routes, tokens and internal
hosts. Fetch the full URL list once per apex, then grep it. Keep each result
as a lead, not a finding.

```bash
# every archived URL of the apex and subdomains
curl -s "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey" > wb.txt
# Common Crawl index (pick a recent index id)
curl -s "https://index.commoncrawl.org/CC-MAIN-2025-38-index?url=*.{domain}&output=json&fl=url" | jq -r .url > cc.txt
```

| Pattern (grep -iE on the URL list) | Finds | Next |
|---|---|---|
| `\.(sql\|bak\|backup\|old\|orig\|zip\|tar\|gz\|7z\|rar)(\?\|$)` | removed backups and dumps | fetch the archived copy, check live |
| `\.(env\|ini\|conf\|cfg\|config\|properties\|toml\|yaml\|yml)(\?\|$)` | config files | fetch, validate secrets |
| `\.(pem\|key\|pfx\|p12\|ppk\|jks\|kdbx)(\?\|$)` | key material | fetch, stop |
| `\.(log\|txt)(\?\|$)` with `error\|debug\|access` | logs | fetch, read |
| `\.(xls\|xlsx\|csv\|doc\|docx\|pdf\|pptx)(\?\|$)` | documents | fetch, read metadata |
| `\.(json\|xml)(\?\|$)` with `api\|export\|config` | data and config responses | fetch |
| `/\.git/\|/\.svn/\|/\.hg/\|/\.DS_Store` | VCS metadata once exposed | check live, git-dumper |
| `/(admin\|administrator\|manage\|console\|dashboard\|panel)` | historic admin paths | probe live |
| `/(swagger\|api-docs\|openapi\|graphql\|graphiql)` | API docs | probe live |
| `/(actuator\|heapdump\|env\|jolokia\|phpinfo\|server-status)` | debug endpoints | probe live |
| `[?&](token\|access_token\|auth\|api_key\|apikey\|key\|secret\|password\|pwd)=` | credentials in query strings | validate, stop |
| `[?&](reset\|invite\|verify\|confirm\|code\|signature\|sig\|expires)=` | reset, invite and signed links | test replay (own accounts) |
| `[?&](redirect\|redirect_uri\|return\|returnTo\|next\|url\|dest\|continue)=` | redirect and SSRF params | test |
| `[?&](file\|path\|page\|include\|template\|doc\|download)=` | LFI and traversal params | test |
| `[?&](id\|uid\|user_id\|account\|order\|invoice)=[0-9]+` | numeric object IDs | IDOR test (own objects) |
| `/(api\|rest\|v[0-9])/` | API routes, old versions | probe old versions for missing auth |
| `/(upload\|uploads\|files\|attachments\|media)/` | storage paths | note naming pattern, IDOR test |
| `X-Amz-Signature\|X-Goog-Signature\|sig=.*se=` | signed storage URLs | check expiry and scope |
| `/wp-content/uploads/.*\.(sql\|zip\|csv\|xlsx)` | data files in WP uploads | fetch, stop |
| `amazonaws\.com\|blob\.core\.windows\.net\|storage\.googleapis\.com\|digitaloceanspaces\.com` | bucket names referenced | test listing |

| urlscan query (`us '<query>'`) | Finds | Next |
|---|---|---|
| `domain:{domain}` | all scanned URLs of the apex | grep with the patterns above |
| `page.domain:{domain} AND page.url:*token*` | tokens in scanned URLs | validate, stop |
| `page.domain:{domain} AND (page.url:*reset* OR page.url:*invite* OR page.url:*verify*)` | live recovery links | test, report |
| `page.domain:{domain} AND page.url:*redirect*` | redirect URLs | test |
| `page.domain:{domain} AND page.url:*.env` | env files | fetch, stop |
| `page.domain:{domain} AND filename:*.map` | source maps | download, mine |
| `domain:{domain} AND task.method:automatic AND page.status:200 AND page.url:*admin*` | admin pages seen live | probe |
| `page.domain:{domain} AND page.title:"Index of"` | listings | list, stop |
| `page.domain:{domain} AND (page.title:"Swagger UI" OR page.title:"GraphiQL")` | API consoles | pull spec |
| `page.domain:{domain} AND page.title:"phpMyAdmin"` | DB consoles | check auth |
| `hash:<sha256 of homepage> AND NOT page.domain:{domain}` | clones and origin copies | verify ownership |
| `page.ip:<ip> AND NOT page.domain:{domain}` | other hosts on a target IP | verify ownership |
| `page.asn:AS<number>` | org ASN pivot (proven ranges only) | record hosts |
| `page.tlsIssuer:"{brand}"` | internal CA certs | record hosts |
| `certificate.subject_cn:{domain}` | scans of cert-matched hosts | record |
| `task.url:*{domain}* AND page.url:*docs.google.com*` | pages linking Google Docs | read |
| `task.url:*{domain}* AND (page.url:*s3.amazonaws.com* OR page.url:*blob.core.windows.net*)` | pages referencing buckets | test listing |

OTX: `https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list`
(already wrapped as `otx {domain}`); grep it with the same patterns.

### Advanced: runnable CDX, urlscan and Common Crawl filters

Wayback CDX filters run server-side (`filter=`, `collapse=`, `from`/`to`), so
they cut transfer and noise. `{domain}` is the apex. Pipe through `sort -u`;
`statuscode:200` limits to captures that served content.

| Query | Finds | Next |
|---|---|---|
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.(sql\|bak\|zip\|tar\.gz\|7z\|env\|pem\|key\|kdbx)$&filter=statuscode:200` | archived backups, env and keys that returned 200 | fetch snapshot, check live, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*(token\|access_token\|api_key\|apikey\|secret\|password)=` | credentials in archived query strings | validate once, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*[?&](redirect\|redirect_uri\|return\|returnTo\|next\|url\|dest\|continue\|callback)=http` | redirect and SSRF params holding URLs | test, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*[?&](file\|path\|page\|include\|template\|doc\|download\|dir)=` | LFI and traversal params | test own host paths, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*[?&](debug\|test\|admin\|dev\|internal\|trace)=` | debug and privilege params | test on own account |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*/(api\|rest)/v[0-9]+/` | versioned API routes (old versions) | probe old versions for missing auth |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*/(v0\|v1\|beta\|legacy\|old\|internal)/` | legacy and internal API prefixes | probe |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.(js\|json)$&filter=statuscode:200` | JS and JSON assets for endpoint mining | download, grep routes and keys |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.map$` | source maps | download, mine |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*\.(xls\|xlsx\|csv\|doc\|docx\|pdf\|pptx)$&filter=statuscode:200` | documents | read metadata only |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*(actuator\|heapdump\|phpinfo\|server-status\|jolokia\|swagger\|graphiql\|\.git/\|\.svn/)` | debug and VCS paths ever seen | probe live, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*X-Amz-Signature\|.*GoogleAccessId\|.*[?&]sig=` | signed URLs captured | check expiry, stop |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*(reset\|invite\|verify\|confirm\|magic).*[?&](token\|code\|key)=` | recovery and invite links | test own-account equivalents, report |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=mimetype:application/(json\|xml)&filter=statuscode:200` | archived API responses | fetch, read leaked fields |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=statuscode:30[12]&filter=original:.*[?&]url=` | redirect endpoints that redirected | test |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original,timestamp&collapse=urlkey&from=2015&to=2020&filter=statuscode:200` | older endpoints (before hardening) | diff against live |
| `https://web.archive.org/cdx/search/cdx?url={domain}/robots.txt&output=text&fl=timestamp,original&collapse=digest` | every distinct robots.txt revision | diff for removed Disallow paths |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}&matchType=domain&output=text&fl=original&collapse=urlkey&filter=original:.*(staging\|dev\|uat\|internal\|test)\.` | env subdomains ever archived | resolve, probe |
| `https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey&filter=original:.*/(upload\|uploads\|files\|attachments)/.*[0-9a-f]{8}` | upload paths with id-like names | pattern for IDOR on own files |
| `https://index.commoncrawl.org/CC-MAIN-2025-38-index?url=*.{domain}/*&output=json&fl=url,status,mime&filter==status:200&filter=~url:.*(\.env\|\.git\|\.sql\|backup\|config)` | Common Crawl captured config and backups | fetch WARC range, stop |
| `https://index.commoncrawl.org/CC-MAIN-2025-38-index?url=*.{domain}/*&output=json&fl=url&filter=~url:.*[?&](token\|key\|secret\|password)=` | tokens in crawled URLs | validate once, stop |
| `https://index.commoncrawl.org/CC-MAIN-2025-38-index?url=*.{domain}&matchType=domain&output=json&fl=url&filter=mime:application/json` | crawled JSON APIs | read |
| `https://otx.alienvault.com/api/v1/indicators/hostname/{domain}/url_list?limit=500&page=1` | OTX URL list per hostname | grep with the patterns above |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20page.url:*token*&size=100` | urlscan hits with tokens | validate once, stop |
| `https://urlscan.io/api/v1/search/?q=domain:{domain}%20AND%20(page.url:*reset*%20OR%20page.url:*invite*%20OR%20page.url:*magic*)&size=100` | live recovery links | test, report |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20(page.url:*X-Amz-Signature*%20OR%20page.url:*GoogleAccessId*%20OR%20page.url:*sig=*)&size=100` | scanned signed URLs | check expiry |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20page.url:*access_token*&size=100` | OAuth tokens in scanned URLs | validate once |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20(page.url:*.env%20OR%20page.url:*.sql%20OR%20page.url:*.bak%20OR%20page.url:*.pem)&size=100` | sensitive files scanned | fetch once |
| `https://urlscan.io/api/v1/search/?q=domain:{domain}%20AND%20page.status:200%20AND%20page.title:(%22Swagger%20UI%22%20OR%20%22Jenkins%22%20OR%20%22Grafana%22%20OR%20%22Kibana%22)&size=100` | ops UIs scanned live | check auth |
| `https://urlscan.io/api/v1/search/?q=task.url:*{domain}*%20AND%20page.domain:(docs.google.com%20OR%20notion.site%20OR%20airtable.com%20OR%20app.box.com)&size=100` | scans where the target links to share sites | read |
| `https://urlscan.io/api/v1/search/?q=hash:<sha256>%20AND%20NOT%20page.domain:{domain}&size=100` | same page on other hosts | verify ownership |
| `https://urlscan.io/api/v1/search/?q=page.domain:{domain}%20AND%20date:>now-30d%20AND%20page.url:*admin*&size=100` | recent admin URLs | probe |

## 5. Technology-specific surface

Match the product first (headers, cookies, title, favicon, paths), then run
the product's queries. Each row is a lead into the matching skill; version to
CVE through `cve_queue`.

| Query | Finds | Next |
|---|---|---|
| `site:{domain} inurl:/wp-content/plugins/ inurl:readme.txt` | plugin versions via readme | version to CVE |
| `site:{domain} inurl:/wp-content/uploads/ intitle:"index of"` | open uploads | sample names, stop |
| `site:{domain} inurl:/xmlrpc.php intext:"XML-RPC server accepts POST"` | XML-RPC enabled | brute/SSRF class, note |
| `site:{domain} inurl:/wp-json/ OR inurl:/wp-json/wp/v2/` | WP REST API | enumerate users, posts, drafts |
| `site:{domain} inurl:/wp-admin/admin-ajax.php` | WP ajax actions | test unauth actions |
| `site:{domain} intext:"Powered by Drupal" inurl:/user/login` | Drupal | version, Drupalgeddon class |
| `site:{domain} inurl:/CHANGELOG.txt intext:"Drupal"` | Drupal version file | version to CVE |
| `site:{domain} inurl:/administrator/ intext:"Joomla"` | Joomla admin | version |
| `site:{domain} inurl:/administrator/manifests/files/joomla.xml` | Joomla version | version to CVE |
| `site:{domain} inurl:/downloader/ OR inurl:/magento_version` | Magento | version to CVE |
| `site:{domain} inurl:/app/etc/local.xml OR inurl:/app/etc/env.php` | Magento config | read, stop |
| `site:{domain} intext:"Powered by Confluence" OR inurl:/login.action` | Confluence | version, anonymous spaces |
| `site:{domain} inurl:/rest/api/content OR inurl:/rest/api/space` | Confluence REST anonymous | read page titles |
| `site:{domain} inurl:/secure/Dashboard.jspa OR inurl:/rest/api/2/serverInfo` | Jira | version, anonymous |
| `site:{domain} inurl:/rest/api/2/project OR inurl:/secure/ManageFilters.jspa` | Jira anonymous projects and filters | read |
| `site:{domain} inurl:/projects/ intext:"GitLab" intext:"Explore"` | GitLab public | list projects |
| `site:{domain} inurl:/users/sign_up intext:"GitLab"` | GitLab open registration | note, scope check |
| `site:{domain} inurl:/_layouts/15/ OR inurl:/_vti_bin/ OR inurl:/_api/web` | SharePoint | anonymous API, version |
| `site:{domain} inurl:/ecp/ OR inurl:/owa/auth/ OR inurl:/autodiscover/autodiscover.xml` | Exchange | version to CVE |
| `site:{domain} inurl:/remote/login OR inurl:/dana-na/ OR inurl:/vpn/index.html` | Fortinet, Pulse, Citrix VPN | version to CVE |
| `site:{domain} inurl:/+CSCOE+/ OR inurl:/global-protect/login.esp` | Cisco ASA, GlobalProtect | version to CVE |
| `site:{domain} inurl:/cgi-bin/ ext:cgi OR ext:pl OR ext:sh` | CGI scripts | Shellshock-class and param test |
| `site:{domain} inurl:/struts/ OR ext:action OR ext:do` | Struts | version, OGNL class |
| `site:{domain} inurl:/console/login/LoginForm.jsp` | WebLogic console | version to CVE |
| `site:{domain} inurl:/CFIDE/administrator OR inurl:/cf_scripts/` | ColdFusion | version to CVE |
| `site:{domain} inurl:/_plugin/head OR inurl:/_nodes OR inurl:/_cat/` | Elasticsearch | counts only |
| `site:{domain} inurl:/api/v1/pods OR inurl:/api/v1/namespaces` | Kubernetes API | anonymous read check |
| `site:{domain} inurl:/v2/_catalog OR inurl:/v2/ intext:"repositories"` | Docker registry | catalog |
| `site:{domain} inurl:/druid/index.html OR inurl:/druid/login.html` | Alibaba Druid monitor | read SQL and sessions, stop |
| `site:{domain} inurl:/nacos/ OR inurl:/nacos/v1/auth/users` | Nacos (auth bypass class) | version, stop |
| `site:{domain} inurl:/xxl-job-admin OR inurl:/ruoyi OR inurl:/jeecg-boot` | Java admin frameworks | default creds documented |
| `site:{domain} inurl:/ibm/console OR inurl:/wps/portal` | IBM WebSphere | version |
| `site:{domain} inurl:/sap/bc/ OR inurl:/irj/portal OR inurl:/sap/public/info` | SAP | version to CVE |
| `site:{domain} inurl:/sap/opu/odata OR inurl:/sap/bc/webdynpro` | SAP OData/WebDynpro | anonymous check |
| `site:{domain} inurl:/aura OR inurl:/s/sfsites/aura OR inurl:/webruntime` | Salesforce Aura | guest record access test |
| `site:{domain} inurl:/apex/ OR inurl:/lightning/` | Salesforce Visualforce | guest access test |
| `site:{domain} inurl:/now/nav/ui OR inurl:/sp OR inurl:/api/now/table/` | ServiceNow | unauth table API test |
| `site:{domain} inurl:/umbraco OR inurl:/sitecore/login OR inurl:/kentico` | .NET CMS | version |
| `site:{domain} inurl:/typo3/ OR inurl:/typo3conf/` | TYPO3 | version, localconf |
| `site:{domain} inurl:/ghost/ OR inurl:/ghost/api/` | Ghost | content API key |
| `site:{domain} inurl:/strapi OR inurl:/admin/init OR inurl:/content-manager` | Strapi | registration, roles |
| `site:{domain} inurl:/directus OR inurl:/items/ OR inurl:/server/info` | Directus | public role |
| `site:{domain} inurl:/_next/data/ OR inurl:/_next/static/ ext:json` | Next.js data routes | read props, secrets |
| `site:{domain} inurl:/__nextjs OR inurl:/_next/image?url=` | Next.js image proxy | SSRF test |
| `site:{domain} inurl:/.nuxt/ OR inurl:/_nuxt/ ext:map` | Nuxt build maps | download, mine |
| `site:{domain} inurl:/static/js/ ext:map` | CRA source maps | download, mine |
| `site:{domain} inurl:/rails/info OR inurl:/rails/mailers` | Rails dev routes | read, stop |
| `site:{domain} inurl:/telescope OR inurl:/horizon OR inurl:/nova-api` | Laravel Telescope/Horizon/Nova | read requests, stop |
| `site:{domain} inurl:/_debugbar/open OR inurl:/_ignition/health-check` | Laravel debugbar and Ignition | report, stop |
| `site:{domain} inurl:/admin/ intext:"Django administration"` | Django admin | exposure, note |
| `site:{domain} inurl:/__debug__/ OR inurl:/silk/` | Django debug toolbar and Silk | read requests, stop |
| `site:{domain} inurl:/api/swagger OR inurl:/swagger/v1/swagger.json` | ASP.NET Swagger | pull spec |
| `site:{domain} inurl:/hangfire OR inurl:/elmah OR inurl:/glimpse.axd` | .NET ops dashboards | read, stop |
| `site:{domain} inurl:/umbraco/ OR inurl:/App_Data/ OR inurl:/bin/ ext:dll` | .NET artifacts | download, decompile |
| `site:{domain} inurl:/cgi-bin/luci OR inurl:/cgi-bin/webproc` | router UIs | note |
| `site:{domain} inurl:/appsettings.Development.json` | .NET dev config | read, stop |
| `site:{domain} inurl:/WEB-INF/web.xml OR inurl:/WEB-INF/classes/` | exposed Java WEB-INF | read, stop |
| `site:{domain} inurl:/META-INF/ ext:xml OR ext:MF` | Java manifests | read versions |
| `site:{domain} inurl:/crossdomain.xml OR inurl:/clientaccesspolicy.xml` | Flash/Silverlight policy (wildcards) | read |
| `site:{domain} inurl:/robots.txt intext:"Disallow: /admin" OR intext:"Disallow: /backup"` | sensitive paths disclosed in robots | probe each path |
| `site:{domain} inurl:/sitemap.xml intext:"/admin" OR intext:"/internal"` | internal paths in sitemap | probe |
| `site:{domain} inurl:/security.txt OR inurl:/.well-known/security.txt` | security contact and policy | record |
| `site:{domain} inurl:/.well-known/assetlinks.json OR inurl:/apple-app-site-association` | mobile app links (package names) | fetch the apps |
| `site:{domain} inurl:/version OR inurl:/health OR inurl:/info intext:"version"` | version endpoints | record versions |

## 6. Indexed tokens and share links

Anything with a bearer value in the URL that a search engine indexed. Two
questions decide whether it is reportable: is the link still valid, and does it
expose the target's data or act as its credential. Test your own account's
links for expiry and reuse; for third-party hits confirm only that the page
loads, read one screen, and stop. Add `after:2023-01-01` to favour live links.

### Tokens and state in indexed URLs

| Query | Finds | Next |
|---|---|---|
| `site:{domain} inurl:"reset-password" OR inurl:"resetpassword" OR inurl:"password/reset" inurl:token= -inurl:request` | password reset links with tokens | test if still valid with own account class, report, never use |
| `site:{domain} inurl:"/reset/" inurl:uid= OR inurl:uidb64= inurl:token=` | Django reset links | same |
| `site:{domain} inurl:"verify" inurl:"email=" inurl:"token=" OR inurl:"code="` | email verification links bound to an address | check replay, report |
| `site:{domain} inurl:"magic-link" OR inurl:"magiclink" OR inurl:"auth/callback" inurl:token=` | passwordless login links | check expiry and single use, report |
| `site:{domain} inurl:"invite" inurl:token= OR inurl:key= -inurl:request after:2023-01-01` | team invite links | check expiry and role, report |
| `site:{domain} inurl:"accept-invite" OR inurl:"accept_invitation" OR inurl:"invitations/accept"` | invite acceptance pages | check role and reuse |
| `site:{domain} inurl:"access_token=" OR inurl:"id_token=" OR inurl:"refresh_token="` | implicit-flow tokens in URLs | validate once, stop |
| `site:{domain} inurl:"eyJ" inurl:token OR inurl:jwt OR inurl:auth` | JWT in URL | decode header and exp only, stop |
| `site:{domain} intext:"eyJhbGciOi" intext:"eyJzdWIiOi" -inurl:docs -inurl:jwt.io` | JWT bodies in pages | decode exp, never replay beyond one read call |
| `site:{domain} inurl:"sso_token=" OR inurl:"auth_token=" OR inurl:"login_token=" OR inurl:"ticket=ST-"` | SSO tickets and tokens | check validity, stop |
| `site:{domain} inurl:"SAMLResponse=" OR inurl:"RelayState=" -inurl:docs` | SAML artefacts in URLs | decode assertion fields, stop |
| `site:{domain} inurl:"api_key=" OR inurl:"apikey=" OR inurl:"client_secret=" inurl:http -inurl:docs` | keys in query strings | validate once, stop |
| `site:{domain} inurl:"signature=" inurl:"expires=" OR inurl:"expiry=" OR inurl:"exp="` | generic signed URLs | check expiry and scope |
| `site:{domain} inurl:"X-Amz-Signature=" inurl:"X-Amz-Credential="` | AWS presigned URLs | check `X-Amz-Expires` and object, stop |
| `site:{domain} inurl:"X-Amz-Security-Token=" OR inurl:"AWSAccessKeyId=" inurl:"Signature="` | SigV2/STS presigned links | same |
| `"storage.googleapis.com" "GoogleAccessId=" "Signature=" "{domain}" OR "{brand}"` | GCS signed URLs | check `Expires`, stop |
| `"X-Goog-Signature=" "X-Goog-Credential=" "{brand}"` | GCS V4 signed URLs | same |
| `site:blob.core.windows.net "{brand}" inurl:"sv=" inurl:"sig=" inurl:"se="` | Azure SAS URLs | check `sp`, `srt`, `se`; flag write or list permission, stop |
| `site:blob.core.windows.net "sp=racwdl" OR "sp=rwdl" OR "srt=sco" "{brand}"` | high-permission SAS tokens | report, stop |
| `site:{domain} inurl:"download" inurl:"token=" ext:pdf OR ext:zip OR ext:xlsx` | tokenised document downloads | check token entropy and expiry |
| `site:{domain} inurl:"/share/" OR inurl:"/shared/" OR inurl:"/s/" inurl:token= OR inurl:key=` | in-app share links | check guessability |
| `site:{domain} inurl:"/public/" intext:"shared by" OR intext:"Shared with you"` | public share pages in app | confirm data is intended-public |
| `site:{domain} inurl:"unsubscribe" inurl:"token=" OR inurl:"u=" intext:"@"` | unsubscribe links exposing address | enumeration test with own id, report |
| `site:{domain} inurl:"preview" inurl:"token=" OR inurl:"preview_id=" OR inurl:"draft"` | CMS preview tokens | check draft content, stop |
| `site:{domain} inurl:"session_id=cs_live_" OR inurl:"payment_intent=pi_" OR inurl:"client_secret=pi_"` | Stripe checkout and intent IDs in URLs | read-only status check, stop |
| `site:{domain} inurl:"order" inurl:"token=" OR inurl:"guest=" intext:"Order confirmation"` | guest order links | test IDOR with own order, stop |
| `site:{domain} inurl:"sessionid=" OR inurl:"PHPSESSID=" OR inurl:"JSESSIONID=" OR inurl:"ASP.NET_SessionId="` | session ids in URLs | confirm live, report |
| `site:{domain} inurl:"debug=true" OR inurl:"debug=1" OR inurl:"test=1" OR inurl:"admin=true" OR inurl:"role=admin"` | privilege and debug parameters | parameter test on own account |
| `site:{domain} inurl:"password=" OR inurl:"passwd=" OR inurl:"pwd=" -inurl:forgot -inurl:reset` | passwords in query strings | confirm, stop |

### Public share links of SaaS tools

Anchor on `{brand}` or `{domain}` plus a structural URL fragment so only real
shares match. A hit is reportable when the document is internal, not when it
is a marketing sheet. Read the title and first screen only.

| Query | Finds | Next |
|---|---|---|
| `site:docs.google.com/spreadsheets/d "{domain}" intext:"password" OR intext:"internal" -intext:"template"` | public Sheets with internal data | counts only, stop |
| `site:docs.google.com/document/d "{brand}" intext:"confidential" OR intext:"do not distribute"` | public Docs | read first screen, stop |
| `site:docs.google.com/forms "{brand}" inurl:viewform intext:"employee" OR intext:"internal"` | internal forms | note, stop |
| `site:drive.google.com/file/d OR site:drive.google.com/drive/folders "{brand}" OR "{domain}"` | public Drive files and folders | list names only, stop |
| `site:docs.google.com/presentation/d "{brand}" intext:"internal" OR intext:"roadmap"` | public decks | read, stop |
| `site:script.google.com/macros/s "{brand}" OR "{domain}"` | public Apps Script web apps | read endpoint behaviour, stop |
| `site:notion.site "{brand}" OR "{domain}" intext:"internal" OR intext:"credentials" OR intext:"runbook"` | public Notion pages | read, stop |
| `site:notion.so "{brand}" inurl:"?v=" OR inurl:"pvs=" intext:"password"` | shared Notion DBs | read, stop |
| `site:airtable.com/shr "{brand}" OR "{domain}"` | public Airtable shared views | field names and row count, stop |
| `site:airtable.com/embed "{brand}"` | embedded Airtable bases | same |
| `site:app.box.com/s "{brand}" OR "{domain}"` | Box shared links | list names, stop |
| `site:dropbox.com/s OR site:dropbox.com/scl "{brand}" OR "{domain}"` | Dropbox shared links | list names, stop |
| `site:1drv.ms OR site:onedrive.live.com "{brand}" OR "{domain}"` | OneDrive personal shares | list names, stop |
| `site:{brand}-my.sharepoint.com inurl:"/:x:/" OR inurl:"/:w:/" OR inurl:"/:b:/" OR inurl:"/:f:/"` | anonymous SharePoint/OneDrive links | read first screen, stop |
| `site:figma.com/file OR site:figma.com/proto OR site:figma.com/design "{brand}" internal` | public Figma files | note, stop |
| `site:miro.com/app/board "{brand}" OR "{domain}"` | public Miro boards | read, stop |
| `site:lucid.app/lucidchart OR site:lucid.app/documents "{brand}"` | public Lucid diagrams (architecture) | read, stop |
| `site:whimsical.com OR site:excalidraw.com "{brand}" architecture OR infra` | public diagrams | read, stop |
| `site:loom.com/share "{brand}" OR "{domain}"` | public Loom recordings | title only, stop |
| `site:calendly.com "{brand}" OR "{domain}" -inurl:/{brand}` | internal Calendly pages | note, stop |
| `site:typeform.com/to "{brand}" intext:"internal" OR intext:"employee"` | public Typeform | note, stop |
| `site:forms.gle OR site:jotform.com "{brand}" "{domain}"` | form links | note, stop |
| `site:{brand}.typeform.com OR site:{brand}.jotform.com OR site:form.jotform.com "{brand}"` | branded forms and responses | note, stop |
| `site:public.tableau.com "{brand}" OR "{domain}"` | Tableau Public workbooks | check data scope, stop |
| `site:lookerstudio.google.com/reporting OR site:datastudio.google.com/reporting "{brand}"` | public Looker Studio reports | check data scope, stop |
| `site:app.powerbi.com/view "{brand}" OR "{domain}"` | public Power BI reports | check data scope, stop |
| `site:{domain} inurl:"/public/dashboard/" OR inurl:"/public/question/" OR inurl:"/embed/question/"` | Metabase public and embed links | read columns, stop |
| `site:{domain} inurl:"/public/dashboard/" OR inurl:"/dashboard/snapshot/" OR inurl:"/d/" inurl:"orgId="` | Grafana public dashboards and snapshots | read, stop |
| `site:{domain} inurl:"/r/" intitle:"Redash" OR inurl:"/embed/query/"` | Redash public query embeds | read, stop |
| `site:{domain} inurl:"/superset/dashboard/" inurl:"standalone=" OR inurl:"/embedded/"` | Superset standalone dashboards | read, stop |
| `site:trello.com/b "{brand}" OR "{domain}" -inurl:/b/*/templates` | public Trello boards | read card titles, stop |
| `site:asana.com/0 OR site:app.asana.com "{brand}" inurl:"/list" OR inurl:"/board"` | public Asana projects | read, stop |
| `site:{brand}.monday.com OR site:view.monday.com "{brand}"` | public monday boards | read, stop |
| `site:clickup.com/t OR site:sharing.clickup.com "{brand}"` | public ClickUp tasks | read, stop |
| `site:linear.app "{brand}" inurl:"/issue/" OR inurl:"/share/"` | public Linear shares | read, stop |
| `site:{brand}.slack.com OR site:join.slack.com/t "{brand}"` | public Slack invites and archives | check open join, stop |
| `site:discord.gg OR site:discord.com/invite "{brand}" internal OR staff` | staff Discord invites | note, stop |
| `site:app.hubspot.com OR site:share.hsforms.com OR site:meetings.hubspot.com "{brand}"` | HubSpot shares | note, stop |
| `site:{brand}.docsend.com OR site:docsend.com/view "{brand}"` | DocSend decks | read, stop |
| `site:pitch.com/public OR site:canva.com/design "{brand}" internal` | public Pitch and Canva decks | read, stop |
| `site:scribd.com OR site:slideshare.net OR site:yumpu.com "{domain}" internal OR confidential` | document hosting leaks | read, stop |
| `site:postman.com/{brand} OR site:documenter.getpostman.com "{brand}" OR "{domain}"` | public Postman docs | pull collection, grep for tokens |
| `site:studio.apollographql.com/sandbox OR site:apollographql.com "{brand}"` | shared Apollo Studio sandboxes | read schema, stop |
| `site:codepen.io OR site:jsfiddle.net OR site:codesandbox.io OR site:stackblitz.com "{domain}" api_key OR token OR secret` | demo code with live keys | validate once, stop |
| `site:replit.com OR site:glitch.me OR site:vercel.app OR site:netlify.app "{brand}" ".env" OR "API_KEY"` | forgotten demo deployments with keys | validate once, stop |
| `site:hub.docker.com "{brand}" OR "{domain}" -inurl:/_/` | org Docker Hub repos | check image layers for env, stop |
| `site:npmjs.com OR site:pypi.org "{brand}" internal OR "@{brand}/"` | internal packages published publicly | check content, dependency-confusion note |
| `site:jfrog.io OR site:cloudsmith.io OR site:packagecloud.io "{brand}"` | hosted registries | check anonymous, stop |
| `site:{brand}.webhook.office.com OR site:hooks.slack.com/services "{brand}"` | webhook URLs | do not post, report, stop |
| `site:hooks.slack.com/services "{domain}" OR "{brand}"` | Slack webhook URLs indexed | report, never post, stop |
| `site:discord.com/api/webhooks "{brand}"` | Discord webhooks | report, never post, stop |
| `site:hub.zapier.com OR site:hooks.zapier.com OR site:maker.ifttt.com "{brand}"` | automation hooks | report, stop |
| `site:sheets.googleapis.com OR site:www.googleapis.com/drive "{domain}" key=AIza` | Google API URLs with keys | test restrictions, stop |
| `site:{domain} inurl:"/embed/" OR inurl:"/widget/" inurl:"api_key=" OR inurl:"public_key="` | embed URLs with keys | check key scope |
