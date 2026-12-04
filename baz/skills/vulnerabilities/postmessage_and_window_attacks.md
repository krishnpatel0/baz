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
