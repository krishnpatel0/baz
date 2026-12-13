---
name: postmessage_and_window_attacks
description: Cross-window attacks in the browser — postMessage listeners with missing or broken origin checks, structured-clone escaping bypasses, iframe frame-jumping, window.opener tabnabbing and window.name/location leaks — turned into DOM XSS or data theft
---

# postMessage and Cross-Window Attacks

Modern apps talk between windows: widgets, payment dialogs, embedded forms,
OAuth popups, chat bubbles, analytics. Each `message` listener is an input
that ignores the same-origin policy unless it checks `event.origin` correctly.
The disclosed reports that paid found listeners that evaluated or rendered
message data with no origin check, with `indexOf`/prefix checks, or behind
escaping that a structured-clone object bypassed.

## Attack surface

| Where | What to look for |
|---|---|
| Listeners in first-party and third-party scripts (marketing forms, chat widgets, payment/wallet dialogs, help centers) | `addEventListener("message", ...)`, `onmessage`, jQuery `$(window).on("message")` |
| Senders | `postMessage(data, "*")` carrying tokens, form contents or OAuth codes |
| OAuth / SSO popups | codes or tokens posted to `opener` without a target origin |
| Pages opened with `target=_blank` and no `rel=noopener` | `window.opener.location` can be replaced (tabnabbing) |
| Pages that read `window.name`, `location.hash` or `document.referrer` into the DOM | cross-window input |

## Detection — probe and signal

| Probe | Vulnerable signal |
|---|---|
| Find listeners: DevTools "Event Listeners → message", search bundles for `addEventListener("message"` and `.origin` (`javascript_analysis`) | listener present |
| Read the origin check | none; `indexOf(...)` / `includes` / `startsWith` (bypass with `https://target.com.attacker.tld`); unescaped regex dot; `endsWith("target.com")` (bypass with `eviltarget.com`); check after the dangerous call |
| From your own page, `frame.postMessage(payload, "*")` or `win.postMessage(...)` after `window.open` | your data reaches the sink: DOM write, `eval`, navigation, `location = data.url`, form submit |
| Escaping bypass: send an object, array, `Blob`, nested object where a string is expected | escaping applied to strings only; the object path reaches the sink unescaped |
| Frame-jumping: target frames a third-party iframe; get code into *that* origin (its own XSS/JSONP), then message the parent | parent trusts the third-party origin |
| Listen for messages the target sends: `window.addEventListener("message", e => log(e.data))` in your opener/parent | tokens, form data or codes sent with target origin `*` |
| `target=_blank` links to user-controlled URLs without `noopener` | your page can set `window.opener.location` |

## PoC skeleton

Most targets send `X-Frame-Options`/`frame-ancestors`, so open a window instead
of framing:

```html
<script>
const w = window.open("https://target.com/page-with-listener");
window.addEventListener("message", e => console.log("FROM TARGET", e.origin, JSON.stringify(e.data)));
setTimeout(() => {
  w.postMessage({type: "render", html: "<img src=x onerror=alert(document.domain)>"}, "*");
  w.postMessage({url: "javascript:alert(document.domain)"}, "*");   // navigation sinks
}, 3000);
</script>
```

Match the message shape the listener expects (read it from the bundle: the
`e.data.type` it switches on, the field it writes). Serve the page from
`/workspace/pocs/` with `python3 -m http.server 8088 -d /workspace/pocs`, open
`http://127.0.0.1:8088/pm.html` in the browser tool while logged in as the
victim account, and confirm with `browser_evaluate` or the dialog. Popups need
a user gesture in a real browser: say so in the report (one click).

## Proof standard

- A hosted PoC page on a domain you control that, when visited by a logged-in
  victim (your second account), executes script in the target origin or
  receives sensitive data — with the browser evidence step showing it.
- Quote the vulnerable listener code and why its origin check fails.

## Anti-patterns

- Reporting a listener without a reachable sink or sensitive data.
- Tabnabbing on links the program does not control (comments, user profiles) — usually informational.
- `postMessage(..., "*")` carrying non-sensitive data.

## Tells from disclosed reports

- **Origin checks that are prefix or substring matches.** Shopify preview/admin bars compared `event.origin` to `iframe.src` without a trailing slash, so `https://foo.myshopify.com.attacker.tld` passed (#381192, #387544). Marketo forms used `0 === allowed.indexOf(e.origin)`, which accepts any origin that is a prefix of the allowed one (register a short look-alike domain; #499030). Upserve used `indexOf` then `eval(e.data.exec)` (#603764).
- **The origin check is satisfied by being the opener.** Drift widget `e.source === window.opener` is always true when your page opened the target (#374919); PlayStation transact accepted `origin === document.referrer` and the attacker controls the referrer by opening the window (#900619). Open the target from your page and message it.
- **"Logged-in store" as the origin check.** Shopify's embedded app SDK only verified the message came from a window logged into the same store; cookie-stuff plus login CSRF so the victim is "logged in" to the attacker's store, then send `setWindowLocation` with a `javascript:` URL (#422043). Related SDK handlers with the same shape: `Shopify.API.Modal.initialize` `data.src` (#602767), `remoteRedirect` (#576532, #646505), `pushState` pathname `/../pages/xss` and `abc:d../pages/xss#//` (#662083, #868615, #883867), Button objects opening `javascript:` in the opener context (#217745), Modal.input twine template `[%= value %]` (#217790). Read the SDK's message names and feed each action's argument to a navigation or template sink.
- **Escaping applied to strings only.** Shopify digital-wallet code escaped string fields but a structured-clone object skipped the escape (#231053). Always resend the same field as an object, array or number.
- **Any-origin RPC listeners.** Lark postMessage RPC without origin (#876022), reveal.js `setupPostMessage` calling any method from any origin (#691977), Khan Academy's `autolink` building `<a href="e">` from a message (#1758132), Lyst `marked(data.notes)` into `innerHTML` (#1031644), Jetpack trusting `widgets.wp.com` where a DOM XSS on that host (frame-jump) reaches every Jetpack site (#2371019). Fuzz every `type`/`action` the listener switches on.
- **Origin check bypassed by scheme.** Slack's check was bypassed with an `ftp:` origin for an attacker with MITM capability (#210654); `null`/`file:`/`sandboxed iframe` origins pass naive `== "null"`-style allowances. Test `data:`/sandbox frames and unusual schemes.
- **Browser extensions relay page messages with the extension's privileges.** Grammarly's content script forwarded page `postMessage` data to the background page, which fetched URLs and opened WebSockets with the user's extension cookies (#389108, #395729). From any web page, send messages in the extension's format and watch for cross-origin requests that carry the user's session.
- **Extension pages leak identity to web pages.** A Bitwarden prompt page at `moz-extension://<UUID>/bar.html` loaded in a frame the page could read exposed the per-user UUID, a stable fingerprint (#337189). Check whether extension-internal frames are embeddable or reflect their URL.
- **Native shells expose message bridges.** Brave iOS `U2F.postMessage` and Playlist/WindowRender scripts callable from cross-origin subframes gave universal XSS (#993670, #1436558); Android WebView JS interfaces reachable from attacker-loaded deeplink pages (Grab #401793). In-app browsers often trust any frame.
- **Listeners on `window.name`, `location.hash`, localStorage.** help.twitter stored `lastArticleHref` in localStorage and rendered it later (#297968); Slack's convertro `cvo_sid1=111&;typ=` hash smuggled parameters into third-party JSONP (#146336). Persist-then-render paths survive page reloads, so a single message is enough.
