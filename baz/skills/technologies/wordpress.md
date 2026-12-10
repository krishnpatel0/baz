---
name: wordpress
description: WordPress targets — version/plugin/theme enumeration without wpscan, REST and AJAX endpoint authorization, user enumeration that matters, xmlrpc abuse, and turning a vulnerable plugin version into a proven exploit
---

# WordPress

WordPress core is hardened; the bugs are in **plugins and themes** (and in how
sites configure them). The workflow is: enumerate exact plugin versions, map
them to known CVEs (`cve_queue`), then test the plugin's own REST routes and
`admin-ajax.php` actions for missing capability checks — that class finds new
bugs, not just n-days.

## Fingerprint and enumerate

wpscan is not in the sandbox; these give the same data:

| What | Request | Signal |
|---|---|---|
| Is it WP | `/wp-login.php`, `/wp-json/`, `/wp-includes/js/wp-embed.min.js`, `<meta name="generator">` | 200 / JSON index |
| Core version | `/feed/` (`<generator>`), `?ver=` on core assets, `/wp-links-opml.php`, `/readme.html` | `6.x.y` |
| Plugins | page source `wp-content/plugins/<slug>/`, `/wp-json/` namespaces (`"namespaces":["contact-form-7/v1",...]`), then `/wp-content/plugins/<slug>/readme.txt` → `Stable tag:` and changelog | slug + version |
| Plugin brute force | `ffuf -u https://t/wp-content/plugins/FUZZ/readme.txt -w wp-plugins.txt -mc 200` (top-plugins list from SecLists `CMS/wp-plugins.fuzz.txt`) | hidden plugins |
| Themes | `/wp-content/themes/<slug>/style.css` (`Version:`) | slug + version |
| Users | `/wp-json/wp/v2/users`, `/?author=1` redirect to `/author/<name>/`, `/wp-json/wp/v2/users?search=a`, oEmbed `/wp-json/oembed/1.0/embed?url=` | usernames |
| Templates | `nuclei -u https://t -tags wordpress,wp-plugin -severity medium,high,critical` | known misconfig/CVE hits to verify by hand |

Map every plugin and theme to its known vulnerabilities. `vulnx` knows plugin
slugs poorly; WPVulnerability (free, no key, aggregates CVE, Wordfence and
WPScan data with exact version ranges) does:

```bash
# wpv plugin|theme SLUG  -> affected range, CVE / Wordfence / WPScan refs, CVSS, EPSS
wpv(){ curl -s -m 30 "https://www.wpvulnerability.net/$1/$2/" | jq -r '.data.vulnerability[]? |
  "\(.operator.min_operator // "") \(.operator.min_version // "") .. \(.operator.max_operator // "") \(.operator.max_version // "")  unfixed=\(.operator.unfixed)  cvss=\((.impact | objects | .cvss3.score // .cvss.score) // "-")  epss=\((.impact | objects | .epss) // "-")  \(.name)\n    \([.source[]?.link] | join(" "))"'; }
wpv plugin contact-form-7
wpv theme astra
```

Keep the entries whose range contains the installed version (`lt 5.3.2`
means fixed in 5.3.2; `unfixed=1` means no fix exists yet), then read the
Wordfence or WPScan advisory for the vulnerable route, parameter and required
role, and **reproduce** — a version match alone is not a finding (see
`reconnaissance/version_hunting`, `exploitation/version_1day`). Wordfence
advisories name the exact function and capability check that is missing,
which is usually the whole PoC.

## Endpoints where new bugs live

| Surface | Test | Vulnerable signal |
|---|---|---|
| Plugin REST routes `/wp-json/<ns>/v1/...` (list from `/wp-json/`) | call each route unauthenticated and as a Subscriber | data or actions without auth — `permission_callback` is `__return_true` or missing |
| `admin-ajax.php?action=<name>` (names from plugin JS: `action:"..."`) | call `wp_ajax_nopriv_*` actions unauthenticated, `wp_ajax_*` as Subscriber | privileged action performed; nonce not required, or nonce leaked to low-priv pages |
| `/wp-json/wp/v2/posts?status=draft`, `?context=edit`, `/wp-json/wp/v2/users?context=edit` | as low-priv | drafts/private posts, user emails |
| `/wp-json/wp/v2/users/<id>` POST as Subscriber with `roles: ["administrator"]` | role change (plugin-introduced) |
| File upload/import features in plugins | `.php`, `.phar`, `.phtml`, SVG with script, ZIP with traversal | `insecure_file_uploads`, `path_traversal_lfi_rfi` |
| Shortcodes and form plugins | input rendered on pages | stored XSS — contributor-level XSS into admin views is the common critical chain |
| `?rest_route=/wp/v2/users` | alternative routing when `/wp-json` is blocked | same data |
| `xmlrpc.php` | `system.listMethods`; `pingback.ping` with your URL | pingback = SSRF/origin IP disclosure (low unless internal reach); `system.multicall` = amplified brute force |
| Debug/backup files | `/wp-config.php.bak`, `.wp-config.php.swp`, `/wp-content/debug.log`, `/wp-content/uploads/` listing, `/backup*.zip` | secrets — `secret_validation` |
| Installer | `/wp-admin/install.php`, `/wp-admin/setup-config.php` on a fresh/half-configured site | site takeover (critical; verify carefully and stop) |

Privilege ladder to test with: unauthenticated → Subscriber (most sites allow
registration: `/wp-login.php?action=register`) → Contributor/Author (if you can
obtain test accounts). Most plugin bugs are "Subscriber can do X".

## Real-world patterns

`search_disclosed_reports(query="wordpress plugin")`, `query="wp-json"`, `query="xmlrpc"`:

- WordPress #436928 — RCE as admin despite hardening; #205481 — `unzip_file` path traversal.
- Automattic #733248, #707720 — stored XSS on wordpress.com; #591302 — WP-JSON DoS through cached CORS header.
- Many programs rate `xmlrpc.php` enabled and `/wp-json/wp/v2/users` username listing as informative — see anti-patterns.

## Proof standard

- Plugin slug and exact version (readme/changelog evidence), the vulnerable route/action, and the request as an unauthenticated or low-privilege user that performs the privileged read/write.
- For n-days, the CVE id plus your reproduction on the target (not the advisory's screenshot).
- For stored XSS chains, show it firing in an administrator's view (your own test admin, never the site owner's).

## Anti-patterns

- "xmlrpc.php is enabled", "users can be enumerated via /wp-json", "readme.html exposes version" — closed as informative by most programs. Use them as recon.
- Version-matched CVEs reported without reproduction (backports and patched forks exist).
- Brute-forcing wp-login/xmlrpc credentials on production.
- Running the install wizard on an exposed `install.php` beyond confirming the page is reachable — report, don't take over.

## Tells from disclosed reports
- **SSO plugins don't close the old doors:** OneLogin users got the default password `@@@nopass@@@`, and `xmlrpc.php` still honoured it (Uber $7k). The plugin's own login bypass gave $10k.
- **Unauthenticated `admin-ajax.php` actions** in plugins (Formidable Pro preview, shortcode SQLi, Grab $4.5k).
- **Setup and install pages left open** (DoD WordPress takeover via the setup configuration).
- `/wp-json/wp/v2/users` and `xmlrpc.php` pingbacks alone are usually rejected.
