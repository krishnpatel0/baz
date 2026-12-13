---
name: client_side_path_traversal
description: Client-side path traversal (CSPT) — user input that the frontend places in the path of its own authenticated fetch/XHR, redirected with ../ to another API endpoint; CSPT2CSRF (state-changing requests that carry the app's own CSRF tokens and headers), CSPT to XSS through attacker-controlled JSON, stored CSPT, detection and proof
---

# Client-Side Path Traversal (CSPT)

A single-page app builds API URLs from user input and calls them with the
user's credentials:

```js
const id = new URLSearchParams(location.search).get("articleId");
fetch(`/api/articles/${id}`, { headers: { "X-CSRF-Token": token } });
```

With `articleId=../../users/me/email?x=`, the browser sends an **authenticated
request, from the target's own origin, with the app's CSRF token and custom
headers**, to an endpoint the attacker chose. Same-origin request, legitimate
headers: SameSite cookies, CSRF tokens and `Origin` checks do not stop it.
That is why CSPT turns "unexploitable" actions into one-click account changes
(CSPT2CSRF), and why it is a growing source of high and critical bounties.

## Where it hides

- **Sources:** route parameters (`/article/:id`), query parameters, the hash
  (`#/view/123`), `postMessage` data, values stored server-side and later
  interpolated into a fetch (usernames, file names, object ids from another
  user: **stored CSPT**, no click on a crafted link needed).
- **Sinks:** `fetch`, `XMLHttpRequest`, `axios`, `ky`, GraphQL clients with
  REST fallbacks, `<img>`/`<script src>` built from input, service-worker
  routes, server-side rendering code that fetches with the user's cookie
  (Next.js server components, Nuxt `useFetch` on the server: that becomes
  SSRF-like).
- **Frameworks decode differently:** React Router and Next.js decode `%2F` in
  some versions and not others; Angular's router keeps segments encoded; Vue
  Router decodes params. The same payload may need `../`, `..%2F`, `%2E%2E%2F`
  or `..%252F` depending on where decoding happens.

## Find candidates

1. **Read the JavaScript** (`js/files/` from recon, source maps when present):
   ```bash
   cd /workspace/recon/<domain>/js/files
   grep -nE "fetch\(\`[^\`]*\\$\{|axios\.(get|post|put|delete|patch)\(\`[^\`]*\\$\{|\.(get|post|put|delete)\(['\"\`]/api/[^'\"\`]*['\"\`] *\+" *.js | head -100
   grep -nE "(params|query|searchParams|route\.params|useParams|router\.query)\.[A-Za-z_]+" *.js | head -100
   ```
   Note every request path that includes a value from the URL, the route, or
   another user's data.
2. **Watch the app do it:** in the browser tools, open a page with a canary in
   each source (`?id=CSPTCANARY123`, `/article/CSPTCANARY123`, `#CSPTCANARY123`),
   then `browser_network_requests` and look for the canary inside a request
   **path** (not just a query value).
3. **Confirm traversal:** replace the canary with `../CSPTCANARY` and variants
   (`..%2F`, `%2e%2e%2f`, `..%252F`, `..;/`, `%2e%2e/`) and check the outgoing
   request's final path in the network log. Append `?` or `#` to cut off the
   rest of the path (`../../users/me?` drops the original suffix).

## Turn it into impact

### CSPT2CSRF

List the endpoints the redirected request can reach **with the method and
body the original fetch uses**:

- the original is a `GET`: find state-changing `GET` endpoints (logout-all,
  delete, approve, unsubscribe, "resend", toggles, actions behind
  `GET /api/.../confirm`), or endpoints that leak data into the page;
- the original is a `POST`/`PUT`/`DELETE` with a fixed or partly controlled
  body: find another endpoint of the same method whose required fields the
  body satisfies (`{"id": ...}`, `{"status": ...}`), e.g. a `POST
  /api/comments/{id}/like` redirected to `POST /api/users/{id}/roles` or
  `/api/teams/{id}/members/{uid}/remove`.

The victim only opens a link on the target's own domain. Combine with
another user's stored value for a zero-click version.

### CSPT to XSS

Point the fetch at an endpoint that returns **content you control**, which the
app then renders unsafely (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`, a
markdown renderer, a template):

- a file you uploaded (avatar, attachment, import) served from the same origin
  as `application/json` or text, holding the JSON shape the component expects
  with an XSS payload in a rendered field;
- an API that echoes input into JSON (a profile field, a search result);
- an open redirect on the same origin (fetch follows same-origin redirects with
  credentials; cross-origin redirects drop them).

### CSPT to data leak or SSRF

- A redirected GET whose response the app displays shows data from another
  endpoint in the victim's session (tokens, PII) only if you can also read it:
  look for the result being posted somewhere you control, or stored.
- Server-rendered fetches built from the URL (SSR) become requests from the
  server: test internal paths (`../../internal/`, `../../../admin`) and see
  `ssrf`.

## Proof standard (Baz)

- The source (URL with the payload) and the sink (the JavaScript line, file and
  line number, or source-map path).
- `evidence_steps`: a `browser` step that opens the crafted link as the victim
  test account and captures the network log showing the redirected request
  (final path, cookies/CSRF header sent), then a step showing the effect (the
  changed state read back, the executed XSS with `alert(document.domain)` or a
  DOM marker), and a control step with a benign value.
- Use your own two test accounts (attacker crafts, victim clicks); never
  another user.

## False positives

- The traversal stays inside the same resource collection with no new action.
- The redirected request needs a method, body or header the original fetch
  cannot produce.
- The server rejects `..` or normalizes it before routing (check the final
  status and body, not only the outgoing URL).
- Cross-origin targets: credentials are not sent, so no CSRF impact.

## Real-world patterns

- CSPT2CSRF (Doyensec research, 2024): a fetch path built from the URL,
  redirected to a state-changing endpoint while carrying the app's own
  anti-CSRF header, giving one-click actions that classic CSRF defences block.
- CSPT to stored XSS: the fetch redirected to an uploaded JSON file that the
  component renders unsafely.
- `search_disclosed_reports(query="client side path traversal")`,
  `query="cspt"`, `query="path traversal fetch csrf"`.

## Tells from disclosed reports

Public CSPT reports are few (about 5 in the library) and mostly unpaid or low; the useful part is how they were found and what they reached.

- **A `?` or `#` at the end of the payload removes the suffix the app appends.** HackerOne's `report_id=99698` loaded `/reports/99698.json`; `report_id=..%2F..%2F..%2F99698%3F` made the XHR go to `/99698?.json` and still carry `X-CSRF-Token`, a limited GET-CSRF ($500, #99708). Any `.json`/`.css`/`/details` suffix is cut the same way.
- **Look in invitation, confirmation and reset-token flows.** `users/confirmation?invitation_token=/../../test` and `users/password/new?invitation_token=/../../test` made the page fetch `/test.json` (HackerOne #301862). Tokens read from the URL and interpolated into a fetch are the classic place; unauthenticated pages count.
- **The value that is traversed need not be a path segment.** A theme/branding parameter (`color_scheme=/../../x`) became `theme.<value>.css`; with a same-origin open redirect, the stylesheet request landed on the attacker's CSS (Acronis #1245165, see `dangling_markup`). Any asset URL the frontend builds from a parameter is a sink: CSS, JSON locale files, icon sets, config bundles.
- **Confirm in the network log, not the address bar.** The proof in the accepted reports is a captured request whose final path differs from the intended one while the CSRF/auth header is attached; LINE Developers Console (#2473862) was triaged on that basis even though only a few actions (availability impact) were reachable.
- **Reachability decides severity.** HackerOne rated its own two reports "limited" or "theoretical" because the only state-changing GET endpoints (Slack integration OAuth) needed a `state` the attacker could not know. Before reporting, list GET endpoints (and the original method's POST/PUT siblings) that act with only the traversed path, and say which one you hit.

## Triage reality

Paid as CSRF/XSS/ATO by the impact reached, not as "path traversal". A CSPT
with no reachable sink is informative; with a one-click role change, email
change or stored XSS it is high to critical.
