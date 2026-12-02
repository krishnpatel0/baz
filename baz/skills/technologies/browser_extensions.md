---
name: browser_extensions
description: Browser extension security (Chrome MV2/MV3, Firefox, Safari) — unpacking, message passing from web pages and content scripts, externally_connectable and web_accessible_resources, privileged API abuse, injected UI and DOM XSS into extension pages, and data leakage to sites
---

# Browser Extensions

Extensions sit between every website and powerful browser APIs (cookies, tabs,
storage, native messaging). Bounty-worthy bugs: a **website** can make the
extension leak data or perform privileged actions, or can inject script into an
extension origin. Password managers, wallets (`web3/web3_offchain`) and
productivity extensions are common targets.

## Get the code

```bash
# Chrome Web Store: download CRX by id (e.g. via the crx update URL) then unzip
curl -L -o ext.crx "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=120.0&acceptformat=crx2,crx3&x=id%3D<EXTENSION_ID>%26uc"
python3 - <<'E'
import zipfile, io
data = open("ext.crx","rb").read(); start = data.find(b"PK\x03\x04")
zipfile.ZipFile(io.BytesIO(data[start:])).extractall("ext")
E
```

Firefox: `.xpi` is a zip. Beautify minified JS before reading.

## Read first: manifest.json

| Key | Why |
|---|---|
| `permissions`, `host_permissions` | blast radius: `<all_urls>`, `cookies`, `tabs`, `scripting`, `nativeMessaging`, `debugger`, `webRequest` |
| `content_scripts.matches` | which sites get scripts injected |
| `externally_connectable.matches` | which websites can `chrome.runtime.sendMessage(extId, ...)` to the background directly |
| `web_accessible_resources` | extension pages/files any site can load (iframe) — clickjacking, fingerprinting, DOM XSS entry |
| `content_security_policy` | MV2 `unsafe-eval` etc. |
| `background` (service worker / page) | the privileged code |

## Attack paths — probe and signal

| Path | Probe | Signal |
|---|---|---|
| Web page → content script | content script listens to `window.addEventListener('message', ...)` / DOM events without origin checks; forwards to background | from your page `window.postMessage({type:'GET_DATA'}, '*')` returns data or triggers privileged actions |
| Web page → background (externally_connectable) | `chrome.runtime.sendMessage('<id>', {...})` from an allowed origin (or any origin if wildcards/XSS on an allowed domain) | privileged handler runs without validating `sender.url`/origin |
| DOM XSS in extension pages | data from websites/storage rendered with `innerHTML` in popup/options/injected UI | script in `chrome-extension://` origin → full extension privileges |
| Content-script DOM injection | injected UI built with `innerHTML` from page content | XSS into the page (lower) or extension context leakage |
| `web_accessible_resources` | frame `chrome-extension://<id>/page.html?param=` from your site | clickjacking of extension actions; parameter-driven XSS |
| Autofill / password-manager logic | origin matching (subdomains, iframes, `about:blank`, form `action` mismatches) | credentials filled into attacker-controlled frames/forms |
| Data sent to backends | extension sends visited URLs/page content to vendor APIs | privacy issue; IDOR on vendor API (normal web skills) |
| Native messaging host | messages from extension to native app with weak validation | escalate to local code execution (`host/desktop_applications`) |

Test dynamically: load unpacked in Chromium via the browser tools when possible
(`--load-extension` needs a profile launch the runtime may not support — if not,
analyse statically and build a PoC page that you describe precisely), and inspect
the background service worker with the `devtools` tool.

## Proof standard

- Extension id and version, the vulnerable code (file:line), a hosted PoC page, and the effect in a browser with the extension installed (data exfiltrated to your listener, action performed). Screen recording recommended.

## Anti-patterns

- Reporting broad permissions or MV2 usage as vulnerabilities.
- Attacks requiring another malicious extension already installed.
- Clickjacking of extension pages with no sensitive action.
