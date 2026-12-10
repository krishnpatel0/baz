---
name: hidden_surface
description: Hidden endpoint discovery the way top hunters do it — harvest the target's own vocabulary (URL history, JavaScript, source maps, apps, API docs, page text), generate the names its developers would use (business niche, language, region, naming convention, versions, siblings), then fuzz every host continuously with custom, technology-specific and real-world (Assetnote) lists, recursing into 401/403
---

# Hidden surface: endpoints nobody else has tested

The endpoints that pay are the ones other hunters never request: an
`/api/v1/admin/registration` under a path the UI never links, the `/v2` route
that skipped the new authorisation layer, the lazy-loaded admin chunk of a
single-page app, the staging copy, the export job, the backup. Generic
wordlists find what every scanner finds. What finds the rest is a wordlist made
**from this target**: its own words, and the words its developers would choose.

You are a long-running agent: harvest, generate, fuzz, feed what you find back
into the wordlist, repeat until a full pass yields nothing new, then take the
next host. Never stop while hosts or new words remain.

Rules: in-scope hosts only (program exclusions applied); about 5 requests per
second per host (`ffuf -rate 5 -t 5`, `kr -x 1 --delay 200ms`); stop and slow down on 429 or a
block page; never fuzz CDN edges, static-only hosts or third-party services;
never send state-changing methods to discovered endpoints while fuzzing.

## Layout

```
/workspace/recon/<domain>/hidden/
  words/      harvested and generated words (one file per source) and custom.txt
  lists/      the per-host lists actually run
  runs/       ffuf/kr/feroxbuster JSON per host and list
  done.txt    host<TAB>list pairs already run: never run one twice
  found.txt   every new endpoint: url status size source
  SUMMARY.md  what was found, by host, and what to test first
```

Tools: `ffuf`, `feroxbuster`, `kr` (kiterunner), `xnLinkFinder`, `jsluice`,
`sourcemapper`, `getJS`, `subjs`, `waymore`, `cewler`, `unfurl`, `anew`,
`qsreplace`, `arjun`/`x8`, `shortscan`. Lists:

| Path | What |
|---|---|
| `/opt/wordlists/assetnote/` | real-world lists mined from HTTP Archive: `apiroutes.txt`, `directories.txt`, `parameters.txt`, `php.txt`, `aspx.txt`, `jsp.txt`, `cgi.txt`, `txt.txt`, `xml.txt`, `swagger-wordlist.txt`, `bak.txt`, `dot_filenames.txt`, `raft-large-*.txt`, `do.txt`, `cfm.txt` |
| `/opt/wordlists/assetnote/tech/` | per technology: `spring`, `express`, `django`, `flask`, `rails`, `laravel`, `symfony`, `yii`, `zend`, `tomcat`, `coldfusion`, `adobe_experience_manager`, `apache`, `cherrypy` |
| `/opt/wordlists/assetnote/kite/` | kiterunner API route sets: `routes-small.kite`, `routes-large.kite` |
| `/usr/share/seclists/Discovery/Web-Content/` | `quickhits.txt`, `common.txt`, `raft-*`, `api/`, `graphql.txt`, `Programming-Language-Specific/`, `Web-Servers/`, `CMS/` |

## 1. Harvest the target's own vocabulary

Every word the target already uses is a candidate path, file or parameter on
every other host it owns. Write each source to `words/<source>.txt`.

```bash
D=example.com; R=/workspace/recon/$D; H=$R/hidden; mkdir -p $H/{words,lists,runs}
# URL history and crawl: path segments, file names, parameter names
cat $R/urls/all.txt $R/crawl/*.txt 2>/dev/null | unfurl -u paths | tr '/' '\n' | grep -vE '^$|^[0-9]+$|\.(png|jpe?g|gif|svg|css|woff2?|ico)$' | sort -u > $H/words/paths.txt
cat $R/urls/all.txt 2>/dev/null | unfurl -u keys | sort -u > $H/words/params.txt
# archived URLs with full coverage (more sources than gau), plus archived JS
waymore -i $D -mode U -oU $H/words/waymore_urls.txt 2>/dev/null
# JavaScript: every route, relative path and parameter the frontend knows
getJS -input $R/live/live.txt -complete -resolve 2>/dev/null | anew $R/js/js_urls.txt >/dev/null
xnLinkFinder -i $R/js/js_urls.txt -sf $D -d 2 -o $H/words/xn_links.txt -op $H/words/xn_params.txt -owl $H/words/xn_words.txt
for f in $R/js/files/*.js; do jsluice urls "$f"; done 2>/dev/null | jq -r '.url' | sort -u > $H/words/jsluice_urls.txt
# page text: business vocabulary, product names, headings
cewler -d 2 -m 4 -l -o $H/words/cewler.txt https://www.$D
```

Then the sources scanners skip:

- **Source maps.** For every bundle with `sourceMappingURL` (or `<bundle>.map`
  answering 200): `sourcemapper -url https://H/static/js/main.js.map -output $H/sourcemaps/H`
  (or `-jsurl https://H/static/js/main.js` to find the map from the bundle)
  and grep the recovered sources for routes (`path:`, `fetch(`, `axios.`,
  `/api/`), feature flags, roles and internal hosts.
- **Every webpack/Vite chunk.** The main bundle holds the chunk map
  (`__webpack_require__.u`, `"static/js/" + {…}[e] + ".chunk.js"`, Vite
  `__vitePreload`); build every chunk URL and fetch them all. Lazy-loaded
  chunks for admin, staff, billing and internal tools ship to every visitor.
- **Old JavaScript.** Archived versions of the bundles (`waymore -mode R`, or
  `https://web.archive.org/web/2020*/https://H/static/js/*`) list routes since
  removed from the UI but often still served.
- **API descriptions.** `swagger.json`, `openapi.json`, `/v2/api-docs`,
  `/v3/api-docs`, `/api-docs`, `/swagger-ui/`, `/.well-known/openapi`,
  GraphQL introspection: each one is a complete route list.
- **robots.txt and sitemaps**, live and archived: disallowed paths are what the
  owner wanted hidden.
- **Mobile apps** (when in scope): `apkleaks -f app.apk` and strings from
  `jadx`: mobile APIs are usually wider and older than the web ones.
- **Code and collections** from the leak hunter: route definitions in the
  organisation's public repositories, Postman collections.

Every endpoint found here goes straight into `found.txt` (and the interesting
ones into lead notes); the words go on to step 2.

## 2. Think like the target's developers

This is where you beat a tool: read what step 1 produced and reason about how
this team names things. Write the result to `words/generated.txt`.

**Their convention.** From the known routes, decide: `camelCase`,
`snake_case`, `kebab-case`; plural or singular resources; verbs in paths
(`/getUser`, `/user/list`) or REST; version style (`/api/v1/`, `/v1/api/`,
`/api/2024-01/`); extensions (`.json`, `.do`, `.action`, `.aspx`); prefixes
(`/rest/`, `/svc/`, `/gateway/`, `/bff/`). Generate everything in their style:
a team that wrote `/api/v2/userProfiles` will have `/api/v2/userSettings`, not
`/api/v2/user-settings`.

**Siblings of what exists.** For each known resource generate its CRUD and
admin siblings: `list`, `all`, `search`, `count`, `export`, `import`, `bulk`,
`download`, `upload`, `history`, `audit`, `logs`, `stats`, `report`,
`settings`, `config`, `permissions`, `roles`, `members`, `invite`, `share`,
`me`, `internal`, `admin`, `debug`, `test`; for each version its neighbours
(`v1`…`v4`, `beta`, `alpha`, `next`, `legacy`, `old`, `new`, `internal`,
`private`, `partner`, `mobile`); for each role prefix the others (`/admin`,
`/staff`, `/support`, `/ops`, `/internal`, `/manage`, `/backoffice`,
`/console`, `/superuser`).

**Their business.** The niche decides the nouns. Examples, extend for the
target:

| Niche | Words |
|---|---|
| fintech, payments | payouts, payout, ledger, settlement, reconciliation, kyc, kyb, aml, transfer, beneficiary, iban, wallet, refund, chargeback, dispute, statement, limits |
| e-commerce, marketplace | orders, cart, checkout, coupon, voucher, promo, giftcard, seller, vendor, merchant, inventory, sku, shipment, returns, payout, commission |
| SaaS, B2B | tenant, workspace, org, team, seats, billing, invoice, subscription, plan, sso, saml, scim, audit-log, export, webhook, integration, api-keys, impersonate |
| health | patient, appointment, prescription, claim, provider, records, insurance, lab, ehr |
| travel, booking | booking, reservation, itinerary, pnr, fare, passenger, voucher, partner |
| media, social | creator, payout, moderation, report, ban, stream, upload, transcode, live |
| education | student, course, enrollment, grade, exam, certificate, instructor |

**Their language and region.** A team in Germany names things in German, a
Brazilian team in Portuguese, often mixed with English. Use the site's
languages (`<html lang>`, hreflang, locale paths, the company's country):

| Language | Words |
|---|---|
| German | verwaltung, benutzer, konto, rechnung, bestellung, kunden, mitarbeiter, intern, zugang, berichte, einstellungen, export |
| Spanish | administracion, usuarios, cuenta, factura, pedidos, clientes, empleados, interno, informes, configuracion, exportar |
| Portuguese | administracao, usuarios, conta, fatura, pedidos, clientes, funcionarios, interno, relatorios, configuracoes |
| French | administration, utilisateurs, compte, facture, commandes, clients, employes, interne, rapports, parametres |
| Italian | amministrazione, utenti, conto, fattura, ordini, clienti, dipendenti, interno, rapporti, impostazioni |
| Dutch | beheer, gebruikers, rekening, factuur, bestellingen, klanten, medewerkers, intern |
| Turkish | yonetim, kullanici, hesap, fatura, siparis, musteri, personel |
| Indonesian | admin, pengguna, akun, tagihan, pesanan, pelanggan, karyawan, laporan |

Add the region forms the target uses: locale prefixes (`/en-us/`, `/de-de/`,
`/br/`), country subsidiaries and their domains, local payment and identity
providers (`pix`, `boleto`, `sepa`, `ideal`, `upi`, `aadhaar`, `mpesa`).

**Their names.** Company, product and feature names, codenames from
JavaScript and GitHub, subdomain labels used as paths (`staging.x.com` →
`/staging`), and backup names built from them: `{host}.zip`, `{apex}.tar.gz`,
`{product}_backup.sql`, `backup-{year}.zip`, `db-{yyyy-mm-dd}.sql.gz`,
`{name}.bak`, `{name}.old`, `{name}~`.

Merge and keep it clean:

```bash
cat $H/words/*.txt | tr 'A-Z' 'a-z' | sed 's#^/##' | grep -vE '^.{0,1}$|^.{60,}$|[[:space:]]' | sort -u > $H/words/custom.lower.txt
cat $H/words/*.txt | sed 's#^/##' | grep -vE '^.{0,1}$|^.{60,}$|[[:space:]]' | sort -u > $H/words/custom.txt   # case kept
```

## 3. Fuzz, in this order, on every app host

**Baseline first.** Request two paths that cannot exist; if they answer 200 or
redirect alike, filter by size/words/lines (`-fs`, `-fw`, `-fl`) or use `-ac`.
Match everything (`-mc all`) and filter the baseline out: a 401, 403, 405 or 500
is a finding of existence, not noise.

```bash
U=https://app.$D; N=app.$D
f() { grep -qxF "$N	$1" $H/done.txt 2>/dev/null && return; \
      ffuf -u "$U/FUZZ" -w "$2" -mc all -ac -rate 5 -t 5 -o $H/runs/$N.$1.json -of json $3; \
      printf '%s\t%s\n' "$N" "$1" >> $H/done.txt; }
f custom      $H/words/custom.txt
f quickhits   /usr/share/seclists/Discovery/Web-Content/quickhits.txt
f tech        /opt/wordlists/assetnote/tech/spring.txt          # the stack the fingerprint showed
f directories /opt/wordlists/assetnote/directories.txt
f ext         /opt/wordlists/assetnote/php.txt                  # or aspx/jsp/cgi by stack
```

1. **Custom list** (`custom.txt`), then `quickhits`.
2. **Technology list** for the fingerprinted stack (Assetnote `tech/`,
   SecLists `Programming-Language-Specific`, `Web-Servers`, `CMS`), plus its
   file-extension list (`php.txt`, `aspx.txt`, `jsp.txt`, `do.txt`, `cfm.txt`).
3. **Real-world lists**: Assetnote `directories.txt`, `raft-large-*`.
4. **APIs** (any host or prefix serving JSON): kiterunner sends each route with
   its method, content type and parameters, which a path list cannot.
   ```bash
   kr scan $U -w /opt/wordlists/assetnote/kite/routes-small.kite -x 1 -j 1 --delay 200ms --fail-status-codes 404,400 -o json > $H/runs/$N.kr-small.json
   kr brute $U/api -w /opt/wordlists/assetnote/apiroutes.txt -x 1 -j 1 --delay 200ms --fail-status-codes 404 -o json > $H/runs/$N.kr-apiroutes.json
   ```
   `routes-large.kite` on the main API hosts once the small set is done; also
   the custom list under every API prefix and version found (`$U/api/v2/FUZZ`).
5. **Recursion.** Into every directory that answered 200, 301/302, **401 or
   403**: a forbidden parent often has unprotected children (`/log` 403,
   `/log/log.txt` 200). `ffuf -recursion -recursion-depth 2`, or
   `feroxbuster -u $U/admin/ -w $H/words/custom.txt -d 2 --rate-limit 5 -t 5 --collect-backups --collect-extensions`.
6. **Backups and extensions** of every file found: `--collect-backups`, or
   `ffuf -u "$U/path/fileFUZZ" -w <(printf '%s\n' .bak .old .orig .save .swp ~ .1 .zip .tar.gz .txt .json)`.
7. **Parameters** on every new endpoint: `arjun -u <url> -w /opt/wordlists/assetnote/parameters.txt`
   and again with `words/params.txt` + `xn_params.txt` (the target's own names
   first).
8. **IIS**: `shortscan $U/` gives 8.3 names (`ADMINI~1.ASP`); expand them with
   `custom.txt` words that share the prefix.
9. **Virtual hosts** with the generated names on shared IPs
   (`vhost_and_visual_recon`).

Large lists (Assetnote `directories.txt`, `routes-large.kite`) go only to the
main app and API hosts, never to every subdomain.

## 4. Keep it running

- Every new endpoint and every word in its response (`jsluice`, `xnLinkFinder`
  on the response, JSON keys) goes back into `custom.txt` with `anew`; re-run
  the custom list (cheap) on every host when it grew, under the new prefixes too.
- New hosts from recon or the leak hunter go through the whole pipeline.
- When a pass over all hosts adds nothing, run the next tier of large lists on
  the most valuable hosts; tell root what is left rather than stopping silently.
- `done.txt` prevents repeats across restarts and `--resume`.

## 5. Triage and hand-off

```bash
jq -r '.results[] | [.url, .status, .length, .words] | @tsv' $H/runs/*.json | sort -u | anew $H/found.txt
```

Open every result that is not the baseline. What to look for: admin, staff and
internal panels; API docs; `401`/`403` (hand to the access agent,
`forbidden_and_hidden`); `405` (try the other methods); `500` with a stack
trace; exports, imports, backups, logs, debug, actuator, metrics; old versions;
anything returning data without a session.

- Keep every real endpoint in `found.txt` with its category; write a lead note
  (tag `lead`, the host) for 401/403 paths and anything sensitive.
- Message root with the best ones, so testers start on them first.
- Write `hidden/SUMMARY.md`: per host, new endpoints by type, and the top ten
  to test with why.

## Real-world patterns

- An unlinked API path under an admin route, fuzzed one level deeper, exposed a
  registration endpoint: authentication bypass, $8,560.
- Recursive fuzzing under a 403 directory returned a readable log file.
- Source maps left on in production recovered the frontend's full source and
  internal architecture; one led to an enterprise SSO bypass rated critical.
- Older API versions found by sibling generation (`v1` next to `v2`) skip the
  newer authorisation checks; Swagger files list every route.
- Mobile app endpoints and feature-flagged routes are absent from the web UI.

## Anti-patterns

- Running one huge generic list on every subdomain: slow, noisy, gets the IP
  blocked, and finds what everyone found.
- Matching only 200: a 401/403/405 proves the endpoint exists.
- Trusting status codes on a catch-all host without a baseline.
- Fuzzing CDN, marketing or third-party hosts.
- Calling an endpoint a finding: hidden is not vulnerable. Hand it on with what
  it is and test it.
