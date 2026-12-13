---
name: clickjacking
description: Clickjacking and UI redressing that programs accept — framable state-changing actions, double-clickjacking of OAuth/consent pages, drag-and-drop and self-XSS escalation, with a working PoC
---

# Clickjacking / UI Redressing

"Page is framable" is not a finding. Clickjacking pays only when a framed page
lets a victim perform a **sensitive, state-changing action in one or two clicks**
that an attacker chooses: authorize an OAuth app, change email, delete account,
grant access, make a payment, turn off a security setting, or trigger self-XSS.

## Attack surface

| Page type | Why it matters |
|---|---|
| OAuth / consent / "Authorize app" | one click grants your app tokens to the victim's account |
| Account settings with one-button actions | change email (prefilled via URL), disable 2FA, delete account, make profile public |
| Sharing / access grants | invite attacker as admin, share document, approve request |
| Payments / donations / one-click purchase | money movement |
| Pages with self-XSS in a field, or drag-and-drop targets | escalate unreportable self-XSS to stored/real XSS |
| Browser-extension and in-app webviews | different framing rules |

Pages that **prefill from the URL** (`?email=attacker@...`, `?amount=`, `?role=admin`)
are the best targets: the victim only clicks "Save".

## Detection — probe and signal

| Check | Vulnerable signal |
|---|---|
| Response headers of the sensitive page | no `X-Frame-Options` **and** no `Content-Security-Policy: frame-ancestors` (CSP wins when both exist) |
| `X-Frame-Options: ALLOW-FROM` | ignored by modern browsers → effectively framable |
| `frame-ancestors` with wildcards (`*.target.com`, `https:`) | framable from any subdomain you can control |
| Header only on the HTML shell, not on the route that renders the action (SPA hash routes, `/embed`, `/widget`, `/mobile`, legacy paths) | that route is framable |
| JS frame-busting only (`if (top !== self) top.location = ...`) | defeat with `sandbox="allow-forms allow-scripts"` (no `allow-top-navigation`) |
| Cookie `SameSite` | `Lax`/`Strict` cookies are **not** sent in a cross-site iframe → victim appears logged out in the frame; exploit needs `SameSite=None` or a same-site attacker origin |
| Pages protected from framing but opened with `window.open` | **double-clickjacking**: open a popup, ask the user to double-click, swap the popup to the sensitive page between the two clicks — XFO/CSP do not apply |

Verify in the browser tool, not by headers alone: load your PoC page in
`browser_navigate`, confirm the target renders inside the frame **logged in**,
and that the button is clickable (`browser_snapshot` / screenshot).

## PoC templates

Classic overlay (make the iframe semi-transparent while building, `opacity:0.0001` for the final):

```html
<style>
 iframe{position:absolute;top:0;left:0;width:1000px;height:700px;opacity:0.3;z-index:2}
 button{position:absolute;top:410px;left:120px;z-index:1}
</style>
<button>Claim your reward</button>
<iframe src="https://target.com/settings/email?email=attacker%40evil.tld"></iframe>
```

Frame-buster bypass: `<iframe sandbox="allow-forms allow-scripts allow-same-origin" src=...>`.

Double-clickjacking (works against framing-protected OAuth pages):

```html
<button id=b>Double-click to continue</button>
<script>
b.onclick = () => {
  const w = window.open("about:blank", "", "width=500,height=500");
  document.onmousedown = () => { w.location = "https://target.com/oauth/authorize?client_id=ATTACKER_APP&scope=all&redirect_uri=..."; };
};
</script>
```

(Position the popup so the consent button sits under the second click; the
`mousedown` of the double-click navigates, the `mouseup`/second click lands on "Authorize".)

Drag-and-drop / self-XSS: frame the field and have the victim drag an element whose
`dataTransfer` holds your payload into it.

## Real-world patterns

`search_disclosed_reports(query="clickjacking", vuln_class="clickjacking")`:

- PortSwigger #1274695 — clickjacking escalated to RCE in a scanner's crawler.
- Twitter #85624, #591432 — wormable/feature-abusing clickjacking in cards and Periscope.
- pixiv #2119892 — clickjacking leading to account takeover.
- WakaTime #3287060 — double-clickjacking on the OAuth authorize flow.
- Tumblr #953579 — clickjacking used to trigger self DOM-XSS.

## Proof standard

- A hosted PoC page and a recording or screenshot sequence: victim (your second account) visits, clicks the decoy, and the **state change happened** on the victim account (email changed, app authorized, setting flipped) — verified afterwards in that account.
- The response headers of the framed page, and the cookie `SameSite` value that lets the session load in the frame.
- Number of clicks required and any prefilled parameters.

## Anti-patterns

- Missing `X-Frame-Options` on a login page, marketing page, or a page with no state-changing action. Almost universally closed as informative.
- Ignoring `SameSite`: if the framed page shows logged-out, there is no attack.
- Claiming impact without demonstrating the action completes in the frame (CSRF tokens, confirmation dialogs, re-auth prompts can block it).
- Multi-step attacks requiring many precise clicks — say how many; more than two rarely gets accepted.

## Tells from disclosed reports

About 70% of the 100 reports in this class were header-only noise closed at $0. These are the ones that paid.

- **In-app UI redress without an iframe.** When user markup is allowed but iframes are not, reuse the app's own CSS classes on a link or image: `{<a class=...><img height=10000>}[link]` in RDoc kept the class attribute, giving a full-page invisible overlay or fake login modal (GitLab #662287, $3500). Try this on any wiki/markdown renderer that keeps `class` or `style`.
- **Other frame tags when iframe is filtered.** An editor blocking `iframe/object/embed` still allowed `<frameset><frame>`, loading the same-origin settings page (XFO SAMEORIGIN does not help when the editor is same-origin; Khan Academy #285609).
- **XFO SAMEORIGIN only checks the top.** Nest target, attacker, target: the inner frame's parent is same-origin, so it loads (Twitter player card #85624, wormable via cards in a timeline). `frame-ancestors` absent in Safari then matters.
- **`ALLOW-FROM` is ignored by Chrome.** Pages that rely on it are framable (Periscope $560/$1120, chained to account deactivate).
- **Mobile and alternate hosts.** `m.target.com` or UA-dependent mobile settings pages, and hash routes, often lack the header the main site has (Imgur #103178, Mavenlink #21110). Send a mobile UA and check each host.
- **`sandbox` defeats more than frame-busters.** `<iframe sandbox="allow-forms">` kills a JS `data-confirm` on a pay button while the form still submits, so a one-click payment (Coinbase #54733). `allow-scripts allow-forms` without `allow-top-navigation` defeats `self !== top` busters.
- **Embeddable widgets that carry victim state.** A commerce widget kept name/email prefilled across instances through storage; a 0-opacity framed widget on the attacker site, one click, sends the victim PII to the attacker's merchant (Coinbase #316290). Look for checkout/donate/lead-gen cards that are intentionally framable but hold state.
- **One-click state change on framable cards or consoles.** Lead-gen card sending the victim's email to the card owner (Twitter #154963); developer-app delete, ads campaign create/delete (TikTok $500 x2); sketch editor framable (pixiv $200).
- **Parameter-swapped UI.** `intent/favorite?screen_name=` injected into the next page's follow form, so the victim follows a different account (Twitter #97510 $280); duplicated `screen_name` shows one account, acts on another (#95243).
- **Product-level clickjacking.** AV-injected certificate-warning/override pages being framable allowed a one-click cert override (Kaspersky #463695).
- **Rejected patterns.** Login/SSO pages, donation pages, admin pages needing knowledge of IDs, three-click delete-account chains (Zomato #338569), static S3 sites (cannot set headers), editors allowing raw HTML by design, reverse-proxy "bypass" claims, self DOM XSS needing heavy interaction (Tumblr API console $0), GET-prefilled report/follow messages (Yelp #305128), RTLO in chat (Snapchat), community-hosted instances (out of scope).
