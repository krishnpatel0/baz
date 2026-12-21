---
name: browser-security
description: Browser-internals security testing for browsing-context relationships, postMessage, client-side path traversal, XS-Leaks, service workers, Web Workers, navigation behavior, CSP interactions, caches, and cross-origin state machines
---

# Browser Security

Use this skill when exploitability depends on browser behavior beyond a basic HTML injection. Model origins, browsing contexts, navigation history, workers, caches, router decoding, request metadata, and user activation as explicit state.

Pair this skill with `xss`, `oauth`, `open_redirect`, `csrf`, or `semantic_confusion` when one of those is the primary vulnerability class. For an Electron renderer with a preload or IPC bridge, load `electron_desktop_apps` to analyze whether navigation and origin transitions reach native capability.

## Safety Boundary

- Use a controlled browser profile, synthetic account/data, explicit target allowlist, and a fresh assessment-specific proxy/CA when interception is required.
- Redact tokens, cookies, message contents, storage values, and personal data from console logs, captures, recordings, and reports.
- Treat oversized URLs/headers, cookie inflation, redirect loops, cache exhaustion, and high-rate timing trials as resource/denial-of-service tests; run them only with strict ceilings in a restartable lab.
- Do not attempt to set or spoof browser-generated `event.origin`. Vary the sender URL and record the serialized origin supplied by the browser.
- Restore monkey-patched browser APIs and unregister test workers/caches after validation.

## Browser State Model

For each relevant page or worker, record:

- origin and site, including transitions after navigation
- top-level window, opener, parent, child frames, named contexts, and retained references
- sandbox flags, CSP `frame-ancestors`, COOP, COEP, CORP, and X-Frame-Options
- service-worker controller and scope
- storage access: cookies, local/session storage, IndexedDB, Cache API
- navigation/history entries and redirect type: HTTP, JavaScript, form, meta refresh
- user-activation and interaction requirements
- browser family/version and enabled experimental features

Draw the context graph. Security checks on `event.origin`, `event.source`, or a popup reference are meaningful only when the lifetime and ownership of that context are understood.

## High-Value Surfaces

### postMessage and Window Relationships

- Enumerate listeners and senders; record message schema, origin check, source check, and reachable sinks/actions.
- Validate origins after URL parsing and canonicalization, not with raw-string regexes.
- Test numeric/alternate IP forms, userinfo, path masquerading as a host suffix, and redirects.
- Treat predictable `window.open()` target names and iframe names as potentially shared namespace entries. Confirm reuse within the same browsing-context group, opener chain, COOP state, and relevant navigation/message timing.
- Check whether a blocked intermediate frame leaves a useful browsing-context relationship intact.
- Use random per-flow names or `_blank` with `noopener` where an opener relationship is unnecessary.

### Client-Side Path Traversal

Full payloads, grep commands and the CSPT2CSRF/XSS chains: `client_side_path_traversal`. Trace the complete source-to-request pipeline:

```text
browser URL -> router parser -> route/query/hash accessor -> app interpolation -> fetch/XHR -> final normalized URL
```

- Test path parameters, query parameters, and hashes independently.
- Determine exactly where `%2F`, `%5C`, `%2E`, and double-encoded forms decode or re-encode.
- Instrument `fetch`, XHR, Axios, router navigation, and server-side fetch wrappers to capture the final URL.
- Escalate only after identifying the sink: state-changing API for CSRF-like impact, HTML/attachment response rendered in an unsafe sink for XSS, or server-side fetch for SSRF.
- Do not assume the same framework API behaves identically in client components, server components, and route handlers.

### XS-Leaks and Cross-Origin Oracles

(Detailed oracle catalog, XS-Search PoCs and defence checks: `xs_leaks`.)

Inventory observable signals that do not require reading the cross-origin response:

- load/error events for script, image, stylesheet, frame, media, and module elements
- timing, connection reuse, cache state, redirect count, and navigation success
- window/frame count, focus, history length, and resource dimensions
- browser-generated error pages and status-dependent behavior
- request headers such as `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, and `Origin`

Test controls such as ORB, CORP, COEP, and MIME enforcement. A service worker or alternate fetch path can change request destination metadata and therefore change whether a blocked response becomes a network error or an empty response. Validate the oracle across authenticated and unauthenticated control cases.

### Service Workers and Caches

- Map service-worker registration scope, update lifecycle, controller acquisition, and fetch handlers.
- Inspect Cache API keys and responses; determine whether HTML or JavaScript is served directly from a writable cache.
- Test whether a constrained script context can poison app-managed cache entries later consumed by a normal page or service worker.
- Treat service-worker persistence as high impact, but prove registration/control scope and update survivability.
- Compare a direct subresource request with the same request proxied through `fetch(event.request)`; request destination and mode can differ.

### Web Workers and Constrained Script Execution

When script runs inside a worker, inventory capabilities instead of dismissing it as low impact:

- credentialed same-origin `fetch` for data access and state changes
- `postMessage` gadgets into the main page
- IndexedDB and Cache API shared with other same-origin contexts
- Blob construction and object URLs
- import mechanisms, WebSocket, and available browser-specific APIs

Prove the strongest reliable capability first. If escalation requires a user gesture, document the exact gesture, timing, browser, and visibility rather than calling it zero-click XSS.

### Navigation and Redirect Control

- Distinguish HTTP 30x, script navigation, form submission, meta refresh, and popup navigation.
- Test invalid or blocked URL schemes and WAF-generated error pages only when they support a real flow. Oversized URLs/headers, cookie-path-specific header inflation, redirect limits, and navigation throttling are restartable-lab-only tests with strict size/iteration limits and health checks.
- A sandbox inherited by a new top-level context can selectively block forms, scripts, popups, or navigation; enumerate the exact flag set.
- Preserve and inspect history when a built-in error page replaces the active document; do not assume the errored URL is lost.

### CSP and Browser Parsing

- Evaluate the delivered policy on the exact response, including redirects and error/API/static paths.
- Map nonces, hashes, `strict-dynamic`, allowed schemes, trusted script gadgets, `base-uri`, `frame-ancestors`, and Trusted Types.
- Test parser namespaces and repairs in HTML, SVG, and MathML. A protected attribute or sanitizer rule in the HTML namespace may behave differently after namespace transitions.
- Treat scriptless disclosure of a nonce or trusted URL as a primitive; prove a second controllable sink before claiming bypass.
- For response splitting, consider whether a same-origin endpoint can be turned into a script resource with a controlled body length or framing.

### Local Network and Loopback Access

Identify the browser build, enabled flags, permission state, and enterprise policy; consult its current Local Network Access documentation and verify actual behavior with controlled requests. Test DNS rebinding and browser-to-local-service chains in both permission-denied and permission-granted states. A successful server-side request does not establish browser reachability ([Chrome LNA](https://developer.chrome.com/blog/local-network-access)).

Discover which permission names and aliases the target supports, including `local-network`, `loopback-network`, and `local-network-access`. Record which destination class was permitted before claiming access to both LAN and localhost services ([permission reference](https://developer.chrome.com/release-notes/145#local_network_access_split_permissions)).

### JavaScript Gadget Discovery

- When direct calls are blocked, inspect implicit coercions (`toString`, `valueOf`, iterators, getters, proxies) and callbacks invoked by accessible library functions.
- Search for functions whose `this` object and arguments can be attacker-shaped.
- Build a bounded harness to enumerate reachable globals and observe property reads/calls; avoid assuming one library gadget is universal.
- Validate the complete call chain to a dangerous sink such as navigation, HTML insertion, `eval`, `Function`, or a privileged API.

## Reconnaissance

### Runtime Instrumentation

Instrument in a controlled browser session:

```javascript
const realFetch = window.fetch;
window.fetch = (...args) => {
  const input = args[0];
  const rawUrl = typeof input === 'string' ? input : input.url;
  const url = new URL(rawUrl, location.href);
  const method = args[1]?.method || input?.method || 'GET';
  console.log('fetch', {method, origin: url.origin, path: url.pathname});
  return realFetch(...args);
};

window.addEventListener('message', e => {
  const keys = e.data && typeof e.data === 'object' ? Object.keys(e.data) : [];
  console.log('message', {origin: e.origin, sourceMatches: e.source === window.opener, keys});
}, true);
```

Use the wrapper only in the controlled profile and restore `window.fetch = realFetch` afterward. Do not log bodies, message values, credentials, or query strings.

Also inspect DevTools network initiators, service workers, storage, CSP violations, frame tree, and navigation history. Use raw browser behavior for validation; command-line HTTP clients cannot reproduce origin/window/worker semantics.

### Source Review

- Search for `postMessage`, message listeners, `window.open`, named targets, opener/parent access, frame creation, and sandbox attributes.
- Search for router parameter APIs flowing into `fetch`, Axios, navigation, or HTML rendering.
- Search for service-worker registration, Cache API writes, worker constructors, Blob URLs, and dynamic imports.
- Search for raw HTML sinks and trust escape hatches in every supported frontend framework.
- Compare CSP and framing headers across document, API, static, callback, redirect, and error routes.

## Testing Methodology

1. **Define the browser state** - Origin/site, context graph, policies, workers, storage, and activation.
2. **Identify a source and observable sink** - Message, URL component, cache entry, navigation, load/error event, or implicit call.
3. **Trace transformations** - URL parsing, framework decode, browser normalization, request destination, and document replacement.
4. **Build paired controls** - Same-origin/cross-origin, status success/error, worker/direct, unique/predictable window name, encoded/raw path.
5. **Prove the primitive** - Data transfer, path change, state oracle, cache modification, or context capture.
6. **Escalate deliberately** - Chain to a privileged action, sensitive disclosure, SSRF, or executable DOM sink.
7. **Cross-browser check** - At minimum record Chromium/Firefox/Safari applicability when the primitive is browser-specific.
8. **State interaction requirements** - Click, drag, popup permission, timing window, login state, and visual deception.

## Validation

1. Capture the context graph and relevant policies at exploit time.
2. Show the exact browser-parsed origin or final request URL, not just the attacker-supplied string.
3. For postMessage, prove both message origin and source/context ownership.
4. For XS-Leaks, repeat randomized success/failure trials and quantify separation and noise.
5. For workers/caches, show which later context consumes the modified data.
6. For client-side traversal, capture the final network request and the security-relevant response/action.
7. For interaction-dependent chains, provide a screen recording or deterministic event trace.

## False Positives

- A message reaches a listener but fails schema, origin, source, or state validation before any action
- A router decodes traversal characters but the value never reaches a URL/path sink
- Different load/error behavior caused by unstable network rather than protected state
- Worker script execution with no sensitive API, shared state, main-thread gadget, or meaningful action
- CSP nonce disclosure without a controllable way to reuse it in an executable sink
- Named-window collision blocked by origin scoping, randomized names, COOP, or `noopener`
- Browser-specific behavior reported without the required version, flag, or user interaction

## Pro Tips

1. Treat browsing-context names as attacker-contestable identifiers unless randomized.
2. Query parameters are usually decoded automatically; path parameters vary by router and execution context.
3. Compare request metadata, not just URLs. Service workers can alter destination/mode semantics.
4. A strict origin check does not compensate for attacker control of the supposedly trusted window reference.
5. Error pages, redirects, and blocked frames still mutate history and context relationships.
6. Keep browser-version claims narrow and retest; these behaviors change faster than server-side primitives.
7. Prefer a small state-machine explanation over a large payload catalog.

## Real-world patterns

`search_disclosed_reports(query="postmessage xss")`, `query="xs-leak"`, `query="service worker"`:

- HackerOne #398054 — DOM XSS via postMessage, and #499030 — bypass of that fix.
- Upserve #603764 — DOM XSS via postMessage on login ($2,500).
- Shopify #231053 — XSS on any shop via the structured clone algorithm in a postMessage listener ($3,000).
- HackerOne #207042 — stealing contact-form data via Marketo postMessage frame-jumping.
- Automattic #2371019 — DOM XSS across domains through postMessages.

## Tells from disclosed reports

- **Origin checks that compare against the referrer pass for a window you opened.** PlayStation's `transact.playstation.com` accepted a message when `e.origin` matched the referrer; `win = window.open("https://transact.playstation.com/")` then `win.postMessage({action:"replaceRoute",...})` made the handler render attacker HTML ($1,000, #900619). If the handler trusts "who opened me", open it yourself.
- **Trust established once is not trust per message.** Shopify's checkout sandbox frame validated only the first postMessage's origin, then rendered later `createMapAndMarkers` titles with `<img src=xx: onerror=...>` ($500, #423218); Slack leaked `xoxs-` tokens through a weak postMessage target plus a call-popup redirect (#207170). Send a second message from a different origin after a legitimate handshake.
- **postMessage origin regexes fail on odd schemes.** Slack's check was bypassed from an `ftp:` origin by a network attacker (#210654); Safari accepts `{` in hostnames, so `new.cs.money{.attacker.com` passed a `Referer`/origin regex and enabled site-wide CSRF ($300, #975983). Test `https://target.com.attacker.tld`, `https://attacker.tld/target.com`, `ftp:`, and `{`/`}`/`_` in host labels, on the actual browser.
- **A postMessage that makes a request is a CSRF.** TikTok Ads sent a POST to a caller-chosen endpoint on any message, closing another party's ad account in one click (#1897443); a Shopify structured-clone listener gave XSS on any shop ($3,000, #231053); PlayStation sent an OAuth token to whichever window asked (#826394, $1,000). Read listeners for `fetch`/`$.ajax` calls built from `event.data` as well as for `innerHTML`.
- **`target=_blank` filters are bypassed by odd link syntax.** Phabricator added `rel=noreferrer` to normal links but not to `/\attacker.tld/x`, giving `window.opener.location.replace(...)` tabnabbing ($300, #306414, #317243); Slack's feedback endpoint accepted `path=javascript:...` and a hostile URL via a POST form (#834071). Pair with any user-supplied link rendered in a trusted app.
- **Service workers can steal OAuth callbacks on shared-parent hosts.** A private GitLab Pages site registered a service worker on `attacker.gitlab.io`, intercepted the `/auth` code+state redirect for a collaborator and replayed it, yielding a session usable against other Pages sites ($1,680, #1439552). Any user-controlled subdomain that takes part in a cookie or OAuth flow can register a worker on its own origin.
- **Mobile and embedded browsers are where the browser bugs pay.** Exported Android activities loading `smSPageURL`/`smSPageHTML` extras into a JS-enabled WebView gave universal XSS and cookie theft (Exness SurveyMonkey SDK #532836, #1455987); a `https://3.basecamp.com/<account>/verify?proceed_to=<attacker URL>` deep link opened an attacker page inside the app WebView with the JS bridge, and the bridge's `openNativeImageViewer` preview fetch leaked the bearer token ($6,337, #1372667); Shopify's deep link filter was bypassed with a trailing `../` (#1087744); TikTok deep link to an unvalidated WebView URL (#1500614, #2417516). Test every `https` deep link and exported activity with `adb shell am start -d`.
- **Webview content-type and Chromium-version gaps.** LINE iOS rendered `application/octet-stream` as HTML (#988332, $500); Twitter Android WebViews were exposed to cross-origin iframe UXSS (CVE-2020-6506) through default settings ($560, #906433). Serve test files with odd content types to in-app viewers.
- **Extensions are cross-origin attack surface.** Grammarly's extension accepted a `socket` command from page `postMessage` and opened WebSockets with the extension's cookies and origin (#395729); its backend trusted any extension origin in CORS (#412490, $500); Kaspersky's password manager autofilled sandboxed iframes whose effective origin is `null` (#650085); an HTML injection in a triage extension's modal came from interpolating stored text with `innerHTML` (HackerOne #1874260). Review `window.addEventListener("message")` in content scripts and `innerHTML` in popups.
- **Navigation checks skip non-HTTP origins.** Brave blocked http(s) pages from `chrome-extension://` but not `ftp:`/`file:` pages (#378805), and scanned QR codes with `javascript:` URLs ran in the current origin (UXSS #1884042). Same pattern in web apps: validate the scheme allowlist, not a blocklist, in any "open this URL" feature.

## Triage reality

- postMessage handlers without origin checks are only a finding with a sink or a sensitive action reached; XS-leaks are paid when they reveal user-specific secrets (search results, account state) cross-origin, typically medium.
