---
name: ios_apps
description: iOS app bug hunting — obtaining and decrypting IPAs, static analysis of Info.plist, URL schemes, universal links and entitlements, WKWebView bridges, keychain/storage, App Transport Security, and the backend API
---

# iOS Apps

As on Android, paying iOS bugs are remotely triggerable: a link that drives the
app into an authenticated web view or a sensitive action, a JS bridge reachable
from untrusted pages, tokens leaked to other origins, and backend API flaws.
Local-storage issues on jailbroken devices are rarely in scope.

## Acquire and unpack

- App Store IPAs are **FairPlay-encrypted**. Decrypt on a jailbroken device (`frida-ios-dump`, `bagbak`, `flexdecrypt`) or use a decrypted IPA the program provides. Many programs supply TestFlight/enterprise builds — ask/check the program page.
- Static work in the sandbox:

```bash
unzip -q app.ipa -d ipa && APP=$(ls -d ipa/Payload/*.app)
plutil -p "$APP/Info.plist" 2>/dev/null || python3 -c "import plistlib,sys;print(plistlib.load(open('$APP/Info.plist','rb')))"
codesign -d --entitlements - "$APP" 2>/dev/null || ldid -e "$APP/$(basename "$APP" .app)" 2>/dev/null \
  || strings -a "$APP/$(basename "$APP" .app)" | sed -n '/<plist/,/<\/plist>/p' | head -80   # entitlements (no codesign/ldid in the sandbox)
strings -a "$APP/$(basename "$APP" .app)" | grep -Ei 'https?://|api[_-]?key|secret|token' | sort -u > strings.txt
r2 -q -c 'aaa; afl~URL' "$APP/$(basename "$APP" .app)"   # radare2 is installed; Ghidra headless on demand
# React Native / Cordova: the real code is JS — "$APP/main.jsbundle" or "$APP/www/"
```

## Static: what to read

| Where | Look for |
|---|---|
| `Info.plist` | `CFBundleURLTypes` (custom schemes), `NSAppTransportSecurity` (`NSAllowsArbitraryLoads`, exceptions), `LSApplicationQueriesSchemes`, background modes |
| Entitlements | `com.apple.developer.associated-domains` (universal links → fetch `https://<domain>/.well-known/apple-app-site-association` for the paths the app handles), keychain access groups, app groups |
| Binary strings / class dumps | API base URLs, secrets, hidden endpoints, debug flags; Swift/ObjC class names for URL handlers (`application:openURL:options:`, `scene:openURLContexts:`), `WKScriptMessageHandler` names |
| Embedded resources | `.plist`/`.json` configs, Firebase `GoogleService-Info.plist` (test rules: `technologies/firebase`), bundled JS (React Native `main.jsbundle`, Cordova `www/`) — treat as `reconnaissance/javascript_analysis` |

## Attack classes — probe and signal

| Class | Probe | Signal |
|---|---|---|
| URL scheme / universal link → web view | `app://open?url=https://ios.<id>.oast.fun/` delivered via a web page link or `xcrun simctl openurl booted '<url>'` on a simulator build | WKWebView loads attacker page with session cookies/headers, or bridge accessible |
| WKWebView bridge | from your page: `window.webkit.messageHandlers.<name>.postMessage({...})` | native action or data returned to attacker JS |
| Scheme hijacking | another app registering the same custom scheme receives OAuth callbacks/tokens (custom schemes aren't exclusive) | token sent via custom scheme instead of universal link / ASWebAuthenticationSession |
| Parameter injection in deep links | deep link that performs actions (`app://transfer?to=..&amount=..`, `app://settings/email?new=..`) without confirmation | one-click action on victim account |
| Pasteboard / logging | tokens written to `UIPasteboard.general` or NSLog | low; only with cross-app read impact |
| Keychain / storage | tokens in `NSUserDefaults`, plist, Core Data unencrypted (needs device access) | usually out of scope |
| ATS exceptions | cleartext endpoints carrying tokens | only with a realistic MitM scenario |
| Backend API | all normal web skills (IDOR, authz, mass assignment) — mobile endpoints often older | standard proof |
| React Native / Cordova | bundled JS secrets; Cordova `allow-navigation *` + plugins (file, inappbrowser) from untrusted origins | bridge RCE-like actions |

Dynamic checks (pinning bypass, hooking `openURL` handlers, reading keychain on
a jailbroken device) — see `mobile/mobile_instrumentation`. Without a device,
the iOS **Simulator** cannot run App Store builds; static analysis + backend
testing is still most of the value.

## Real-world patterns

`search_disclosed_reports(query="ios url scheme")`, `query="universal link"`, `query="wkwebview"`:

- Grab #401793 — insecure deep link (Android and iOS).
- Mail.ru #977212 — reading new emails from any inbox via the iOS app's notification center.
- MetaMask #1751333 — URL and transaction-origin spoofing in the mobile browser.
- Slack #404822 — bucket exposing an iOS test build and configuration.

## Proof standard

- App version/build, the handler/scheme and code location (class/method from reversing), the triggering link/page, and the effect on a test account with screen recording or screenshots.

## Anti-patterns

- Jailbreak-required, missing jailbreak detection, missing pinning, screenshot caching — commonly excluded.
- Claims based on strings without exercising the code path.
