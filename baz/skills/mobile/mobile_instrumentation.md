---
name: mobile_instrumentation
description: Dynamic mobile testing with Frida and objection — proxying app traffic, defeating certificate pinning and root/jailbreak detection, hooking methods to observe tokens and crypto, and tracing deep-link handlers
---

# Mobile Dynamic Instrumentation

Purpose: see and replay what the app really sends, and observe code paths that
static analysis can't settle. Pinning/root-detection bypasses are **means**, not
findings — programs almost never pay for "pinning can be bypassed".

## Requirements

- A device or emulator the operator provides (rooted Android emulator image without Play Store, or jailbroken iOS device), reachable via `adb`/USB/SSH.
- `frida-server` matching the client version running on the device:

```bash
# frida-tools and objection are preinstalled in the sandbox
frida --version                                       # e.g. 16.x
# Android: push frida-server-<ver>-android-<arch> to /data/local/tmp, chmod 755, run as root
adb push frida-server /data/local/tmp/ && adb shell "su -c 'chmod 755 /data/local/tmp/frida-server && /data/local/tmp/frida-server &'"
frida-ps -Uai                                         # list apps
```

## Proxy the traffic

1. Point the device at the scan proxy (Caido/Baz proxy): Android `adb shell settings put global http_proxy <host>:<port>`; iOS Wi-Fi proxy settings.
2. Install the proxy CA: Android 7+ ignores user CAs for apps → install as system CA on rooted emulator (`/system/etc/security/cacerts/<hash>.0`, or Magisk module), or patch the app's `network_security_config` with `apktool` and re-sign.
3. Bypass pinning when the app pins:

```bash
objection -g com.target.app explore --startup-command "android sslpinning disable"
objection -g com.target.app explore --startup-command "ios sslpinning disable"
# or a universal script
frida -U -f com.target.app -l frida-multiple-unpinning.js
```

Flutter apps ignore system proxies and CAs (Dart's own TLS): use `reFlutter` or
hook `ssl_verify_peer_cert` in `libflutter.so`, and route with iptables/VPN
(e.g. `ProxyDroid`-style transparent proxy). Xamarin/.NET and React Native have
their own stacks — search for framework-specific scripts on Frida CodeShare via
`web_search`.

Once traffic flows, test the API with the normal web skills — this is where
most mobile payouts come from.

## Root / jailbreak / tamper detection

```bash
objection -g com.target.app explore --startup-command "android root disable"
objection -g com.target.app explore --startup-command "ios jailbreak disable"
```

For custom checks: find the method in jadx/Ghidra (`isRooted`, `checkSu`, `RootBeer`,
`IOSSecuritySuite`) and hook it to return false.

## Hooking to observe

```javascript
// hook.js — Android: log every URL a WebView loads and the headers added
Java.perform(() => {
  const WV = Java.use("android.webkit.WebView");
  WV.loadUrl.overload("java.lang.String").implementation = function (u) {
    console.log("[loadUrl] " + u); return this.loadUrl(u);
  };
  WV.loadUrl.overload("java.lang.String", "java.util.Map").implementation = function (u, h) {
    console.log("[loadUrl+headers] " + u + " " + h.toString()); return this.loadUrl(u, h);
  };
});
```

```javascript
// iOS: trace URL handling
const sel = ObjC.classes.AppDelegate["- application:openURL:options:"];
Interceptor.attach(sel.implementation, { onEnter(a) { console.log("openURL " + new ObjC.Object(a[3]).toString()); } });
```

Useful objection commands: `android hooking watch class <cls> --dump-args --dump-return`,
`android intent launch_activity <cls>`, `ios keychain dump`, `ios nsuserdefaults get`,
`memory search "Bearer"`, `android sslpinning disable`.

| Goal | Hook |
|---|---|
| Find where tokens are added | OkHttp `Interceptor.intercept`, `Request.Builder.header`, `NSMutableURLRequest setValue:forHTTPHeaderField:` |
| Recover request-signing keys / HMAC | `javax.crypto.Mac.doFinal`, `Mac.init` (key bytes), CommonCrypto `CCHmac` |
| Understand deep-link routing | the router class found in jadx; log inputs and the destination screens |
| Bypass client-side checks to reach server bugs | hook feature flags / `isPremium` to expose hidden API calls — then prove the **server** accepts them |

## Proof standard

- The finding is whatever the server or app does wrong; instrumentation steps go in the reproduction section so the triager can follow (frida/objection versions, scripts attached).

## Anti-patterns

- Reporting pinning bypass, root-detection bypass, or "client-side checks can be hooked" as vulnerabilities.
- Hooking to unlock paid features and calling it a bug unless the **server** grants the entitlement.
