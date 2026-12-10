---
name: javascript_analysis
description: Mining JavaScript bundles and source maps for hidden endpoints, parameters, roles, feature flags, secrets and client-side sinks — and turning each into a test
---

# JavaScript Analysis

The front-end bundle is the most complete map of an app's API that you will get
without source access: every route the UI can call, the parameters it sends,
admin-only screens shipped to everyone, feature flags, third-party keys, and the
DOM sinks for client-side bugs. Analyse it early and feed what you find into the
other skills.

## Collect

Collect every script URL from the URL history and the crawl (`urls/js.txt`, `katana -jc` output, `getJS -input live/live.txt -complete`), keep the live ones in `/workspace/recon/<domain>/js/js_urls.txt` (`httpx -l urls/js.txt -mc 200 -silent`), and download them at a low rate into `js/files/`. Mine the whole folder at once: endpoints into `js/endpoints.txt` (`jsluice urls js/files/*.js`, or `grep -ohE "[\"'](/[A-Za-z0-9_./?=&-]{3,})[\"']" js/files/* | sort -u`), full URLs and internal hosts, and secrets into `js/secrets.txt` (`trufflehog filesystem js/files/ --no-update`, `jsluice secrets`, `~/tools/jsniper.sh/jsniper.sh`, `~/tools/JS-Snooper/js_snooper.sh`). Record new endpoints and hosts in the apex's recon fact note, and secrets and other interesting finds as lead notes (tag `lead`) for `secret_validation`. Then go deeper by hand where a bundle matters (source maps, chunks, sinks).


| Source | How |
|---|---|
| Live pages | `katana -u https://target.com -jc -d 3 -silent` (`-jc` parses JS for more URLs), plus the browser tools' network log for lazily loaded chunks — click through the app, then `list_requests` filtered on `.js` |
| Historical | `gau target.com` / `waybackurls target.com` filtered on `\.js(\?|$)` — old bundles often contain removed endpoints that still work |
| Chunks | webpack/Vite chunk manifests: search the main bundle for `"chunk-"`, `__webpack_require__.u`, `import(` and request every chunk name |
| Source maps | for each `x.js` try `x.js.map`; look for `//# sourceMappingURL=`; a `200` with `"sources":[` returns the original source tree |
| Next.js / Nuxt | `/_next/static/chunks/`, `/_next/static/<buildId>/_buildManifest.js` (lists every page route), `/_nuxt/` (see `frameworks/nextjs`) |
| Mobile/desktop | API base URLs and keys also live in APKs/Electron `app.asar` (see `technologies/electron_desktop_apps`) |

Download into the sandbox workspace and work on files, not on the browser:

```bash
cd /workspace/recon/<domain>/js && mkdir -p files && cd files
sort -u ../js_urls.txt | while read u; do curl -sk "$u" -o "$(echo "$u" | md5sum | cut -c1-12).js"; sleep 0.2; done
# source maps → original files
for f in *.js; do u=$(grep -o 'sourceMappingURL=[^ ]*' "$f" | cut -d= -f2); [ -n "$u" ] && echo "$f $u"; done
python3 - <<'E'
import json, pathlib, sys
for m in pathlib.Path(".").glob("*.map"):
    d = json.loads(m.read_text())
    for src, body in zip(d.get("sources", []), d.get("sourcesContent") or []):
        out = pathlib.Path("src") / src.replace("webpack://", "").lstrip("./")
        out.parent.mkdir(parents=True, exist_ok=True); out.write_text(body or "")
E
```

For a single remote map, `sourcemapper -url <bundle>.js.map -output src/` does the same.
With recovered source, switch to white-box methods: `opengrep` rules and the
`custom/source_aware_sast` skill.

## Extract — what to grep for and what each hit means

| Grep (ripgrep) | You found | Next |
|---|---|---|
| `"/api/[^"]+"`, `` `\/api\/[^`]+` ``, `fetch\(`, `axios\.(get|post|put|delete|patch)\(`, `\.request\(\{` | endpoints and methods | add to the endpoint list; test each for `idor`, `broken_function_level_authorization`, `mass_assignment` |
| `admin`, `isAdmin`, `role ===`, `permissions`, `canEdit`, `/internal/`, `/staff/` | client-side-only authorization, hidden admin routes | call the admin endpoints as a normal user |
| `featureFlag`, `flags\.`, `experiment`, `beta`, `LaunchDarkly`, `unleash` | disabled features whose APIs may be live | call them directly |
| `graphql`, `query \w+\s*\(`, `mutation \w+` | GraphQL operations even with introspection off | see `graphql_security` |
| `ws://`, `wss://`, `new WebSocket`, `io\(` | socket endpoints | see `protocols/websocket` |
| `apiKey`, `api_key`, `secret`, `token`, `AKIA[0-9A-Z]{16}`, `AIza[0-9A-Za-z_-]{35}`, `sk_live_`, `xox[abp]-`, `ghp_`, `-----BEGIN` | credentials | run `trufflehog filesystem js/ --only-verified` and `gitleaks detect --no-git -s js/`, then validate with `secret_validation` |
| `s3\.amazonaws\.com`, `storage\.googleapis\.com`, `\.blob\.core\.windows\.net`, `firebaseio\.com`, `supabase\.co` | cloud storage and BaaS | `cloud/*`, `technologies/firebase`, `technologies/supabase` |
| `staging`, `dev\.`, `internal`, `localhost:\d+`, `10\.\d+\.`, `\.corp\.` | non-production hosts | add to scope check, probe with `httpx` |
| `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document\.write`, `eval\(`, `new Function`, `setTimeout\(['"]`, `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust` | DOM XSS sinks | trace the source (`location`, `postMessage`, storage) — see `xss`, `browser_security` |
| `addEventListener\(['"]message`, `postMessage\(` | message handlers | check origin validation — `browser_security` |
| `location\.(href|assign|replace)\s*=`, `window\.open\(` | client-side redirects | `open_redirect` |
| `__proto__`, `merge\(`, `extend\(`, `deepmerge`, `$.extend\(true` | prototype-pollution gadgets | `prototype_pollution` |
| `"version"`, `/\d+\.\d+\.\d+/` near library names | library versions | `retire --jspath js/files` for known-vulnerable libraries, then `cve_queue` |
| Request bodies built in code (`{ userId: ..., role: ... }`) | parameter names the server accepts | feed to `parameter_discovery` and `mass_assignment` |

A compact endpoint extractor:

```bash
rg -oNI --no-filename "[\"'\`](/(api|v[0-9]|graphql|internal|admin)[A-Za-z0-9_/{}.:-]*)[\"'\`]" js/ src/ 2>/dev/null \
  | tr -d "\"'\`" | sort -u > endpoints.txt
```

Track what you found in notes (`create_note`) and the threat model; the
interesting output of this skill is a **test list**, not a file dump.

## Real-world patterns

`search_disclosed_reports(query="api key javascript file")`, `query="source map"`, `query="hidden endpoint javascript"`:

- Stripo #983331, 1Password #2923061, Semrush #1717210 — keys and service tokens in front-end bundles.
- HackerOne #2180521 — a Google Docs link in JS gave read/write access to survey data.
- X #2244229 — dynamically generated JS leaked username/user id cross-domain.
- Basecamp #1104874 — bundler configuration exposing internal package names (dependency confusion — see `custom/npx_confusion`).

## Proof standard

A JS finding is only a lead. Report the **consequence**: the hidden admin endpoint
that returns other users' data, the key that `secret_validation` proved live and
privileged, the DOM XSS that fires in the browser. Quote the bundle URL and the
line (or source-map file) where you found it, and show the follow-up request.

## Anti-patterns

- Reporting "API key in JavaScript" for keys designed to be public (Google Maps browser keys with referrer restrictions, Stripe `pk_live_`, Firebase web config, Algolia search-only keys, Sentry DSNs) unless you show a privileged action.
- Reporting exposed source maps alone. Many programs accept them only with a secret or a vuln found through them.
- Spending hours reading minified code by eye: extract, grep, then read only the functions around hits.
