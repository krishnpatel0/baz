---
name: android_apps
description: Android app bug hunting by static analysis only (no device or emulator) — APK acquisition and decompilation, the manifest's exported components and deep links, WebView bridges and URL checks, intent redirection, content providers, secrets and Firebase config in the APK, React Native and Flutter bundles, and the backend API the app talks to, with proofs that need no device
---

# Android apps (static)

Baz tests Android apps **without a device or emulator**: decompile, read, and
prove. Findings that pay are those a **link click or another app** can trigger
(deep links into authenticated WebViews, exported components that act without
user intent, providers that leak files, intent redirection), plus everything
the APK reveals about the backend: hidden endpoints, live secrets, misconfigured
Firebase, API versions the web no longer uses. Root-only and storage-only issues
are out of scope.

## 1. Get and unpack

APK: `reconnaissance/asset_acquisition`: the official Google Play first (the
configured account), and only when the app is not offered there the vendor's
own download, F-Droid, then APKPure, each checked against the company's
signing certificate. Then:

```bash
cd /workspace/apps/<package>
# an .xapk (split APKs): unzip -q app.xapk -d split; the code is split/<package>.apk,
# native libraries are in split/config.<abi>.apk (unzip it for lib/<abi>/*.so)
apktool d -f base.apk -o apktool_out      # AndroidManifest.xml, res/, smali, assets/ (seconds)
# jadx: ABSOLUTE paths only (its launcher changes directory, so a relative path
# fails with "File not found"). A few minutes on a large app; exit code 3 only
# means some methods did not decompile.
jadx -d "$PWD/jadx_out" --show-bad-code -j 4 "$PWD/base.apk"
apkleaks -f base.apk -o leaks.txt         # URLs, endpoints, keys (noisy: validate each)
```

Tell what the app is built with, because the code may not be in the Java at all:

| Seen in the APK | The real code | Read it with |
|---|---|---|
| `assets/index.android.bundle` | React Native JS | plain JS: `js-beautify`. Hermes bytecode (`file` says "Hermes JavaScript bytecode"): its string table is readable, which is enough to map the backend: `strings -n 10 index.android.bundle \| grep -oE 'https?://[^ "]+'` (strings run together: cut each URL at the next word); for the logic, `pip install hermes-dec` and `hbc-decompiler`, if it supports the bytecode version |
| `lib/*/libapp.so`, `libflutter.so` | Flutter (Dart AOT) | `strings -n 6 libapp.so` for URLs, keys and routes; full recovery needs blutter |
| `assets/www/`, `cordova.js` | Cordova / Ionic | the HTML and JS in `assets/www` |
| `classes*.dex` only | Java/Kotlin | `jadx_out/sources` |

## 2. Map the attack surface

```bash
M=apktool_out/AndroidManifest.xml
grep -nE 'android:exported="true"' $M                                     # exported components
grep -nE '<data android:(scheme|host|pathPrefix|pathPattern|path)' $M | sort -u   # deep links
grep -nE 'autoVerify|debuggable|allowBackup|usesCleartextTraffic|networkSecurityConfig' $M
grep -nE 'android:permission=|protectionLevel' $M                         # who may call what
S=jadx_out/sources        # on a React Native app most of this is the framework: also read the bundle
grep -rnE 'addJavascriptInterface|@JavascriptInterface' $S | head -40      # JS bridges
grep -rnE 'loadUrl\(|evaluateJavascript\(' $S | grep -vE '"https?://' | head -40   # dynamic loads
grep -rnE 'getParcelableExtra\(|getIntent\(\)\.getData\(|startActivit(y|ies)\(' $S | head -60
grep -rnE 'openFile\(|ParcelFileDescriptor|FileProvider|grantUriPermission' $S | head -40
```

| Where | Look for |
|---|---|
| Manifest | exported activities/services/receivers/providers (an `<intent-filter>` also exports on targetSdk < 31); deep-link filters and whether `autoVerify` covers them; `networkSecurityConfig` (user CAs, cleartext domains) |
| WebViews | `setJavaScriptEnabled(true)` + `addJavascriptInterface` (every `@JavascriptInterface` method is callable by any page the WebView loads), `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`, `loadUrl(<data from the intent>)`, the host check in `shouldOverrideUrlLoading` |
| Intents | an extra (`"intent"`, `"next"`, `"redirect"`) passed to `startActivity` (intent redirection to non-exported components), `PendingIntent` with an empty base intent or `FLAG_MUTABLE` |
| Providers | `openFile` building a path from the URI (traversal), `query` with raw `selection` (SQL injection), `grantUriPermissions` on a FileProvider with `root-path` or `.` in `res/xml/*paths*.xml` |
| Network | base URLs per environment (prod, staging, dev hosts), API versions, GraphQL/gRPC schemas (`protocols/grpc`), pinning config, auth header construction |
| Secrets | `res/values/strings.xml`, `BuildConfig`, `assets/`, native libraries (`strings lib*.so`) |

### Sandbox tools for static analysis

Installed in the sandbox (`containers/verify-tools.sh`): `apkeep` (fetch), `apktool`, `jadx`, `apksigner` (signature check), `apkleaks`, `r2`/`rabin2` (native libs), `binwalk`, `strings`, `opengrep`/`semgrep`, `ast-grep` (`sg`), `trufflehog`, `gitleaks`, `js-beautify` (RN bundles), `java`. Not installed: frida, adb, objection, MobSF, an emulator; so write dynamic steps as instructions (`adb shell am start ...`, a PoC app) and prove with code and harnesses.

Concrete patterns (run on `jadx_out/sources` and `apktool_out`):

```bash
# merged manifest: SDK-added exports (libraries inject exported components the app's own source never shows)
grep -nB1 -A8 'exported="true"' $M | grep -E 'name="'
grep -nE '<provider' -A6 $M | grep -E 'grantUriPermissions|authorities|exported|permission'
grep -rnE 'root-path|path="\."|path="/?"' apktool_out/res/xml/            # FileProvider too broad
# permissions: declared vs used (missing protectionLevel, typos, undeclared names)
grep -nE '<permission' -A1 $M; grep -oE 'android:(permission|readPermission|writePermission)="[^"]+"' $M | sort -u
# intent redirection, intent:// parsing, forwarded results
grep -rnE 'getParcelableExtra\(|parseUri\(|URI_ALLOW_UNSAFE|setResult\([^)]*getIntent\(\)|removeLaunchSecurityProtection' $S
# WebView
grep -rnE 'setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|setAllowContentAccess|shouldInterceptRequest|onShowFileChooser|loadDataWithBaseURL|setWebContentsDebuggingEnabled' $S
grep -rnE '"javascript:|evaluateJavascript\(.*\+' $S                                   # JS built by concatenation
# provider path and SQL
grep -rnE 'getLastPathSegment\(\)|getPathSegments\(\)' $S | grep -iE 'new File|File\('  # decoded traversal
grep -rnE 'rawQuery\(|execSQL\(|SQLiteQueryBuilder' $S | head -30                       # with selection concatenated
# file write and code loading (a write bug is RCE if there is a loader)
grep -rnE 'DISPLAY_NAME|OpenableColumns|"_data"' $S
grep -rnE 'DexClassLoader|PathClassLoader|System\.load\(|createPackageContext\(|CONTEXT_INCLUDE_CODE|split_id|verified-splits' $S
# PendingIntent and implicit broadcasts
grep -rnE 'PendingIntent\.get(Activity|Broadcast|Service)\(' $S                       # empty base intent, no FLAG_IMMUTABLE (0x4000000)
grep -rnE 'sendBroadcast\(|registerReceiver\(' $S | grep -vE 'Permission|setPackage'
# caller checks that fail
grep -rnE 'getCallingPackage\(|getCallingActivity\(|checkCallingPermission\(|getCallingUid\(' $S
# secrets (then validate live)
grep -rnE 'AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}|[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com|sk_live_|xox[bp]-' apktool_out/res $S assets 2>/dev/null
grep -rnE 'SecretKeySpec|new SecureRandom\(|Cipher\.getInstance\("(DES|AES)(/ECB)?' $S
```

A semgrep taint rule for intent-to-sink (save as `intent.yml`, run `semgrep --config intent.yml jadx_out/sources`; decompiled code is noisy, expect to read each hit):

```yaml
rules:
- id: intent-extra-to-sink
  mode: taint
  languages: [java]
  severity: WARNING
  message: intent data reaches a sensitive sink
  pattern-sources:
  - pattern: (Intent $I).getParcelableExtra(...)
  - pattern: (Intent $I).getStringExtra(...)
  - pattern: (Intent $I).getData()
  - pattern: (Intent $I).getDataString()
  pattern-sinks:
  - pattern: startActivity(...)
  - pattern: startService(...)
  - pattern: sendBroadcast(...)
  - pattern: (WebView $W).loadUrl(...)
  - pattern: (WebView $W).evaluateJavascript(...)
  - pattern: new File(...)
```

Also check what the APK is built from: the dependency versions (`META-INF/*.version`, `original/META-INF/maven`) for known-vulnerable SDKs (Play Core < 1.7.2, push/analytics SDKs that add exported components), and whether each library's groupId domain has lapsed (MavenGate).

## 3. Prove without a device

Every Android finding is proved with one of these, never with "the code looks
vulnerable":

- **The whole path in code.** Entry (manifest filter or exported component,
  with the line) → every check on the way (quote it) → the sink (jadx path and
  line). Show that no check stops attacker input, and give the exact link or
  intent that drives it: `adb shell am start -a android.intent.action.VIEW -d
  "<link>"` or the Kotlin of a minimal PoC app, written out for the reader to
  run.
- **The check, executed off-device.** URL validation is where deep-link and
  WebView bugs live (`startsWith`, `contains`, `Uri.getHost()` versus
  `getAuthority()`, `endsWith("trusted.com")`). Copy the method into a small
  harness and run it in the sandbox (`java File.java` runs a single source
  file; or port the Kotlin to Python or JS). Mind the parser: the app uses
  `android.net.Uri`, which is lenient (a backslash or a second `@` is accepted
  and split its own way), while `java.net.URI` throws on the same input. A
  harness built on `java.net.URI` can wrongly say "blocked": emulate
  `android.net.Uri` (its `getHost()` takes what follows the last `@` in the
  authority, up to the first `:` or `/`), then feed it bypass candidates:
  `https://attacker.tld\@trusted.com`, `https://trusted.com.attacker.tld`,
  `https://attacker.tld/?trusted.com`, `javascript://trusted.com/%0aalert(1)`,
  `intent://`, `file://`. The harness output is the evidence.
- **The backend, live.** Hidden endpoints, old API versions, missing auth on
  mobile-only routes, IDOR: write them as a fact note (category `wiki`, tags
  `mobile-api`, the host) and a lead note per suspicious route, so web testers get
  them, or test them yourself with the normal web skills.
  Mobile APIs often lag the web's fixes.
- **Secrets and Firebase, live.** Validate every key with
  `reconnaissance/secret_validation` (what it can actually do). Firebase from
  `google-services.json` or `strings.xml` (`firebase_database_url`,
  `google_api_key`, `project_id`): test the rules with `technologies/firebase`
  (open Realtime Database `/.json`, Firestore REST, Storage bucket listing,
  open sign-up with the API key).

A finding that only a running app could confirm (a bridge method's effect, a
race in the UI) is reported only when the code path is complete and every
check is shown; otherwise keep it as a `primitive:` note with the exact PoC
link or intent for a person with a device.

## Attack classes

| Class | Static evidence that proves it |
|---|---|
| Deep link → authenticated WebView | filter accepts the URL; the loaded URL comes from the link; the host check fails in the harness for an attacker host; the WebView attaches the session (cookie sync, `Authorization` header in `loadUrl(url, headers)`) or exposes a bridge |
| JS bridge abuse | `@JavascriptInterface` methods returning tokens or files or performing actions, in a WebView that loads attacker-reachable URLs |
| Exported component without auth | exported, no permission, acts on extras (`--es email`, `--es url`) before any login check |
| Intent redirection | exported component starts an intent taken from its extras; the target is non-exported or a FileProvider URI with grant flags |
| Content provider | exported or granted provider whose `openFile` / `query` takes the path or selection from the URI |
| Leaked secrets | key found, validated live, with its real access |
| Firebase misconfiguration | rules allow reading or writing other users' data, shown with REST requests |
| Backend API | standard web proof against the endpoints the app revealed |

## Real-world patterns

`search_disclosed_reports(query="android deeplink webview")`, `query="intent redirection"`,
`query="content provider"`, `query="firebase android"`:

- Grab #401793 — insecure deep link disclosed sensitive information.
- PayPal #424443, Venmo #401940 — remote session theft via deep link to a WebView.
- KAYAK #1667998 — one-click account takeover via deep link.
- Basecamp #2516732 — account takeover via insecure intent handling.
- ownCloud #377107 — stealing protected files via a provider.
- "Golden techniques to bypass host validations in Android apps" #431002 — URL-validation bypass catalogue.

## Tells from disclosed reports

- **Exported proxies are the master key.** Any exported component that does `startActivity((Intent) getParcelableExtra(..))`, `parseUri`, or `setResult(-1, getIntent())` reaches non-exported activities and, with `FLAG_GRANT_*|FLAG_GRANT_PREFIX_URI_PERMISSION|PERSISTABLE` on the inner intent, every `grantUriPermissions="true"` provider (FileProvider `root-path` or `path="."` gives `/data/data/<pkg>/...`). Inner intent shape: `setClassName(attackerPkg,"Leak")`, `setData(content://auth/)`. (Oversecured, 2020-21)
- **`intent://` sanitising is usually incomplete.** Clearing `component` without `setSelector(null)` leaves `...;SEL;component=...;end` working (Chrome blocks selectors, WebViews do not); a private activity with an intent-filter is reachable by action/data without a component, e.g. `app://secure_handler?url=...`. Flags are stripped by `parseUri` unless `URI_ALLOW_UNSAFE`. (Oversecured, 2020)
- **SDKs add exported components you will not see in the app source.** Read the merged manifest. EngageSDK's exported `MTCommonActivity` parsed a JSON `n_intent_uri` with `URI_ALLOW_UNSAFE` and `setComponent(null)` that returned a different intent, giving persistable grants on 50M+ installs. (Microsoft, 2026)
- **Provider traversal is `getLastPathSegment()`.** It decodes, so `content://auth/..%2Fshared_prefs%2Fx.xml` escapes. Also check `readPermission` set without `writePermission` (open with mode "w" to read), a `?uri=` proxy query, and `selection`/`sortOrder` injection with `UNION SELECT` across tables of a shared DB. (Oversecured, 2023)
- **A file-write primitive is RCE when the app loads code from private storage** (Play Core `verified-splits/config.*`, native libs from `getFilesDir`, plugin APKs). Grep the loaders first, then the writers (display-name traversal, download-to-path, provider `openFile` write). (Oversecured: Play Core CVE-2020-8913, TikTok, Google app)
- **Dirty Stream: `OpenableColumns.DISPLAY_NAME` used as a filename.** Share targets that copy `content://` streams into `new File(dir, name)` let the attacker app return `../shared_prefs/...` or a native-lib path. (Microsoft, 2024)
- **Plugin hosts that never call `checkSignatures` run any app's code.** `createPackageContext(pkg, CONTEXT_INCLUDE_CODE|CONTEXT_IGNORE_SECURITY)` over packages matching a name prefix. (Oversecured, 2020)
- **Auth-helper activities that bounce to a caller URL carry the session.** BROWSABLE `ExternalAuthLogin`-style activities appending `getSessionId()`/token to a redirect extra gave one-click ATO; reach via `intent://...;S.<extra>=https%3A%2F%2Fattacker%2F;end`. (Kayak H1 #1667998, 2023)
- **Deep-link handlers that call state-changing APIs with the stored token** (email change, follow, link account) are CSRF by link; email change plus forgot-password is ATO. Grep `getHost()` switches reaching Retrofit calls. (0x0v1, H1 #583987/#855618)
- **Bridge size decides impact.** TikTok's CVE-2022-28799: deep link + bypassable host check + a 70-method `@JavascriptInterface` including authenticated requests. List every bridge method and return type. (Microsoft, 2022)
- **WebView host checks fail in known ways:** host-only (`javascript://good.com/%0a...`, `file://good.com/`), `endsWith`/`contains`, userinfo spoof `https://good.com@evil.tld`, backslash `https://evil.tld\@good.com` on API<=24, `onNewIntent` UXSS, quote breakout in concatenated JS. Prove each with a harness that mimics `android.net.Uri`. (Oversecured, 2021)
- **`WebResourceResponse` file handlers** (`shouldInterceptRequest` mapping URL path to a file) allow XHR to read app files from any script running in that WebView; Amazon chained it with an open-URL activity. (Oversecured, 2021)
- **Implicit intents leak and can be steered.** `android:priority=999` filters intercept implicit broadcasts/launches; `startActivityForResult` implicit results returning `file:///data/data/<victim>/...` or `../` display names are trusted by pickers; `queryIntentActivities` then `setClassName` pins the attacker. (Oversecured, 2020)
- **Permission mistakes remove protection silently:** no `protectionLevel` (normal), permission declared only in a sibling app, typo in the name, `android:uses-permission` attribute typo on a component, provider forwarding to ContactsContract with the app's own permission. Cross-check every `android:permission` string against `<permission>` declarations. (Oversecured, 2021)
- **PendingIntent with an empty base intent and no `FLAG_IMMUTABLE`** lets the receiver `send()` a `fillIn` intent as the victim. Find where it leaves the app (notification, extra, result). (Black Hat EU 2021)
- **`getCallingPackage()`/`getCallingActivity()` checks are bypassable:** `getCallingPackage()` is null for `startActivity`, so null branches run. (Oversecured on Pixel, 2024; Android docs)
- **Android 16 hardens nested-intent redirection by default**, but not `intent://`, implicit interception, provider traversal or apps calling `removeLaunchSecurityProtection()`. State targetSdk and OS level in the report. (Android docs, 2025)
- **Deep-link ATO is often the OAuth callback:** custom scheme or unverified App Link + IdP accepting the code exchange without PKCE `code_verifier`. Check `https://<host>/.well-known/assetlinks.json` for each `autoVerify` host and test the token endpoint. A lapsed domain in an allowlist is a separate takeover. (Oversecured/Stingrai, 2026)
- **Google API keys gain new powers over time.** A key shipped for Maps/Firebase works for Gemini once the API is enabled on its project. Test `generativelanguage.googleapis.com/v1beta/models?key=` and `/files` (read-only) plus the Android-restriction headers. (CloudSEK, 2025-26)
- **Firebase rules are tested over REST, per collection.** `GET firestore.googleapis.com/v1/projects/<id>/databases/(default)/documents/<col>`, PATCH role fields, Storage metadata-based ownership bypass; legacy FCM server keys (`AAAA...:APA91b...`) validated with `dry_run`. (Intigriti, PortSwigger)
- **Dependencies of an APK can be hijacked** through lapsed groupId domains or renamed `io.github.*` users (MavenGate; 18% of 33,938 domains claimable). Flag as a lead, never publish. (Oversecured, 2024)

## Proof standard

Package, versionName and versionCode, the APK's SHA-256 and where it came from
(and the signature check), the manifest lines and jadx paths with line numbers,
the harness and its output or the live requests, and the PoC link or intent.

## Anti-patterns

- Root-required attacks, `allowBackup=true`, missing pinning or root detection,
  screenshots allowed: out of scope almost everywhere.
- Keys public by design (Firebase web config, Maps keys restricted to the app)
  reported without showing what they can do.
- An exported activity that shows nothing sensitive and does nothing.
- "Vulnerable" code that no exported entry point reaches.
