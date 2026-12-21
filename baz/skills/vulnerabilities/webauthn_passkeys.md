---
name: webauthn_passkeys
description: WebAuthn/passkey/FIDO2 implementation flaws - registration without re-auth, challenge reuse, origin/RP ID/UV/flag validation gaps, userHandle and credential ID confusion, counters, attestation, fallback and recovery downgrade, SSO linking, credential lifecycle - tested with a Python soft authenticator and a virtual authenticator
---

# WebAuthn and Passkeys

WebAuthn moves the secret to an authenticator and binds each signature to an origin, so phishing and credential stuffing mostly stop working. What is left is the **relying-party (server) code** and the **account lifecycle around it**. Almost every real bug is one of: the server skips a verification step it is supposed to perform, the server trusts a field the client controls, a *weaker path to the same account* still exists (fallback, recovery, linking), or credentials are added/removed without proving who is asking. Cryptography is rarely broken; bookkeeping is.

Impact is real when it ends in: login as another user, a **persistent backdoor credential** added by someone who only briefly had a session, a passkey that is accepted for the wrong account or without user verification, or a downgrade that lets phishing work again. "Attestation is `none`" or "passkeys are synced to the cloud" are design choices, not findings.

## Attack Surface

- **Registration** ceremony: `POST /webauthn/register/options` + `/register/verify`; "Add a passkey/security key" in account security settings; sign-up with passkey; post-login passkey upsell prompts
- **Authentication** ceremony: `/webauthn/login/options` + `/login/verify`; username-first and discoverable ("usernameless", conditional UI/autofill `mediation:"conditional"`) flows; passkey as primary login vs second factor
- **Credential management:** list, rename, delete passkeys; "remove all" on password change; deletion/deactivation of the user
- **Fallbacks:** password, SMS/email OTP, magic link, TOTP, recovery codes, support-assisted recovery, "use another device"/hybrid (caBLE) flow
- **Linking:** social/SSO login merged onto an account that has passkeys, passkey enrolled during an OAuth session, enterprise IdP vs local passkey
- **Libraries/servers:** SimpleWebAuthn, py_webauthn, webauthn4j, go-webauthn, WebAuthn-rs, Duo/Okta/Auth0/Keycloak/Authentik/Nextcloud/Gitea/Vaultwarden implementations. Self-hosted apps with a bundled library are the best white-box targets (`search_disclosed_reports(query="webauthn")`)
- **Client side:** XSS or malicious extension on the RP origin (can call `navigator.credentials.*` or wrap it), iframes (`publickey-credentials-get/create` Permissions-Policy), related-origin requests (`/.well-known/webauthn`)

## The checklist the server is supposed to run

Know the verification list, then test each item by omitting or forging it. On **registration** the RP must verify: `clientDataJSON.type == "webauthn.create"`; `challenge` equals the one it issued **for this session, once**; `origin` is on its allow-list; `rpIdHash == SHA-256(expected rpId)`; **UP** flag set, and **UV** flag set if `userVerification:"required"`; the credential ID is not already registered; algorithm is on the allow-list; attestation verified (or deliberately `none`). On **authentication**: `type == "webauthn.get"`; challenge equals the issued one, once; origin; rpIdHash; UP/UV; credential ID belongs to an allowed credential of the **right user**; signature verifies over `authenticatorData || SHA-256(clientDataJSON)` using the stored public key; `signCount` handling; `userHandle` (if present) matches the credential's owner.

## Detection: probe -> signal

Capture a full successful registration and login in the proxy first (browser tool + a virtual authenticator, below). Then mutate the **verify** requests with curl/python.

| Probe | Vulnerable signal |
|---|---|
| **Registration needs no recent auth.** Take a session cookie of a victim (stolen cookie, XSS, CSRF) and POST register options + verify with your own authenticator, no password/MFA prompt | credential added silently = persistent backdoor that survives password change and "log out everywhere". Also test: CSRF on register-verify (cookie auth, no token, simple content type) |
| **Register without email-verified or logged-in state** (pre-account, invitation, password reset page) | credential attached to an account the caller does not own |
| **Replay a captured assertion** (same `clientDataJSON`, `authenticatorData`, `signature`) in a new login | accepted = challenge not single-use or not checked |
| Replace the challenge in the options-request body or send your own `challenge` to `/login/verify` | server verifies against a **client-supplied** challenge (stored only in a cookie/JWT you can rewrite) |
| Challenge predictable: request 20 options, compare | counters, timestamps, short or repeating challenges; same challenge to all users |
| Use a challenge issued for user A in a verify for user B, or for `register` in a `login` verify (and `webauthn.create` vs `webauthn.get` in `type`) | challenge not bound to session/ceremony/user; cross-ceremony reuse |
| **Origin:** `clientDataJSON.origin` = `https://evil.example`, `https://target.com.evil.example`, `http://target.com`, a sibling subdomain, `null`, `android:apk-key-hash:...`; `crossOrigin:true`; extra `topOrigin` | accepted = no/loose origin check (substring, `endsWith`, `startsWith`). Cannot be done through a real browser against a real RP: use the soft authenticator |
| **rpIdHash:** hash of `evil.example`, of the parent domain, of empty string | accepted = RP ID not enforced (credential for any site would work, or a registered-for-another-site credential works) |
| **Flags:** clear UP (0x01), clear UV (0x04), set only BE/BS; send `flags=0` | login works with no user presence/verification even though `userVerification:"required"` was requested (Nextcloud #924393: UV flag never checked, so a stolen key unlocked without its PIN) |
| **signCount:** reuse the same counter; send 0 always; send a lower value than stored | accepted. Real clone detection is "counter must increase when both are non-zero"; many RPs ignore or hard-fail wrongly. Passkeys synced across devices often return 0 always, so rejecting `0` is a bug the other way; report only the case you can exploit |
| **Credential ID not unique / not bound to user:** register the same credential ID (or same public key) on two accounts; log in with victim username but attacker's assertion | login as victim, or wrong-user lookup by credential ID alone |
| **userHandle confusion (discoverable login):** in the verify body set `response.userHandle` to the victim's user id (base64url) while signing with your own credential | server logs you in as the `userHandle` user instead of the credential's owner. Also try omitted, empty, other user's, and duplicate handles; and the registration option `user.id`: a client-chosen `user.id` that is another account's id (account takeover during add-passkey), or a `user.id` that is an email or sequential integer |
| `allowCredentials` in login options | list returned for real users, empty/random for unknown users = username enumeration. Different timing, different credential count, different `transports` |
| **Algorithm:** `alg: -65535` (RS1), `alg: 0`, unsupported alg ids, unsigned/`none` signature if the library accepts attestation-style `none` | accepted = weak algorithm path or verifier crash (500) |
| **Attestation:** register with `fmt:"none"`, `fmt:"packed"` self-attestation, `fmt:"fido-u2f"`, forged `x5c` chain, when the RP says it requires a particular authenticator class/vendor (AAGUID allow-list) | accepted = attestation or AAGUID allow-list not enforced (relevant only where the product claims hardware-only or enterprise-device-only passkeys) |
| **Delete and disable:** delete the only passkey with a stale session; delete someone else's by credential id (IDOR); delete without MFA/re-auth | removal with no step-up lets an attacker strip protections and force a fallback; IDOR on `/credentials/{id}` (see `idor`) |
| User deleted, deactivated, e-mail changed, or org-removed, then the passkey tries to log in | still accepted (Nextcloud #1202590: after user deletion the same user id was re-issued and the old key logged into the new user's account) |

Run baseline negatives first (valid assertion works, mutated one fails) so you know the verify endpoint is really what you are testing, not a WAF or a generic 400.

## Exploitation and Escalation

### 1. Persistent backdoor via unprotected registration

The mundane, high-signal variant: any one-time access (XSS, stolen cookie, CSRF, session fixation, unlocked laptop, OAuth token from a leaked refresh) becomes a **permanent** login by enrolling an attacker-held authenticator, because enrolment asks neither for the password, nor a recent re-authentication, nor an email confirmation, nor sends a notification. Proof: with the victim's session, register your key; then, from a clean jar, log in with the attacker key (passkey as primary login = no password at all). Check also whether:
- the new passkey is exempt from MFA (passkey login skips TOTP because "passkey is MFA") so it bypasses the second factor the victim configured;
- password change, "log out everywhere" and account recovery do **not** revoke passkeys;
- no email/push is sent on enrolment (Legal Robot #251526 added notifications on U2F enable/disable after exactly this report).
CSRF angle: if `register/options` and `register/verify` accept cookie auth plus a form content type, a hosted page can start the ceremony in the victim's browser only if the victim performs the authenticator prompt; the better variant is CSRF on **options** to set attacker-chosen `user.id`/`excludeCredentials` state, or CSRF on delete/rename. Login.gov #263498 (CSRF replacing the personal recovery key beside security keys) shows the pattern for adjacent credential endpoints.

### 2. Wrong-user attachment and lookup confusion

Servers keep a table of `credentialId -> user` and often `userHandle`. Bugs: (a) lookup by credentialId only, with no check that it is the user for whom the challenge was issued; (b) `user.id` taken from the client during registration, so a malicious `user.id=<victim id>` binds your authenticator to the victim; (c) discoverable-login trusts `userHandle` from the response; (d) credential IDs not unique across tenants (multi-tenant SaaS: register the same id in another org); (e) user IDs reused after deletion (Nextcloud #1202590). Recipe: soft authenticator (below) registered as account A, login flow for account B with A's credential and B's username/userHandle, try each field in turn; the server's error message usually names the check that failed.

### 3. Challenge handling

- **Challenge not stored server-side** but echoed from the client (JWT in a cookie, hidden form field): attacker signs their own challenge, replays forever.
- **Not invalidated after use:** captured assertions or assertions obtained by a malicious page (XSS on RP origin calling `navigator.credentials.get` after the user taps) are valid for hours. Look at the expiry, usually 5 minutes is fine; "never" is not.
- **Not bound to the ceremony**: the same challenge works for register and login, for `type` swapped (`webauthn.create` accepted in a login verify), or across users. Test by sending each stored challenge to every ceremony and every user.
- **Session not bound to challenge**: challenge held in a global/Redis key by username, so two parallel logins race and one logs the other in; a challenge issued pre-auth reused post-auth.

### 4. Origin, RP ID and related-origin gaps

- Origin accepted by `contains`/`endsWith`/regex: `https://target.com.evil.example`, `https://eviltarget.com`, `https://target.com:8443`, `http://target.com`. Against a real browser these are blocked by the RP ID rule; the **server-side validation is still a finding** if you can make a *cooperating-origin* mismatch: a sibling subdomain you control (XSS or takeover on `x.target.com` can call `get()` with `rpId:"target.com"`, which browsers allow). Impact there is bounded by the RP's own origin allow-list, so test whether any `*.target.com` is accepted when the RP intended one host.
- **Related Origin Requests** (`https://RP/.well-known/webauthn` listing allowed origins): a stale or overly broad list lets another registrable domain obtain assertions for the RP ID. Read the file; look for dev/staging/partner/dangling domains (`subdomain_takeover`).
- **Iframes:** if `Permissions-Policy` allows `publickey-credentials-get` for `*`, a framed attacker page may ask the user to authenticate in the RP's name (needs clickjacking-style UI, see `clickjacking`).
- Mobile/Android: `android:apk-key-hash:` origins and Digital Asset Links (`assetlinks.json`) accepted too broadly; app-link allow-lists naming debug signing keys.

### 5. Fallback, recovery and downgrade (the usual real break)

A passkey is only as strong as the weakest path to the same account. Test **every** other way in as if the user had registered a passkey:
- Password reset by email or SMS still works and leaves the user logged in without the passkey (and may then allow adding a new passkey: see 1).
- "Can't use your passkey?" -> email OTP/SMS/TOTP, or a `?method=password` / `fallback=1` parameter on the login options endpoint, or an API flag `webauthn_required=false`.
- Account recovery by support or recovery codes that bypass passkey and MFA; recovery codes not rotated when a passkey is added; backup codes never invalidated.
- **Protocol downgrade by an in-path phisher:** the phishing proxy spoofs a User-Agent or hides WebAuthn support so the RP shows the password+OTP page (Proofpoint described this against passkey-enabled Entra sign-in, 2025; not from the report library). Test: does the RP choose the method from client-claimed capability headers/`isUserVerifyingPlatformAuthenticatorAvailable` results sent by the client, with no per-account policy?
- **2FA ordering:** passkey login lands on a session with no MFA step because the code path "password+MFA or passkey" treats a passkey as full MFA, but the account also has policies (admin, SSO-enforced, step-up for sensitive actions). Check step-up routes accept the passkey assertion only for the **same** user and only fresh ones (see `mfa_bypass`).
- Legacy app passwords/API tokens/SSH keys, basic-auth endpoints, other subdomain logins and the mobile API typically ignore the passkey requirement (see `session_management`, `account_takeover`).
- Legal Robot #249346: U2F users were offered TOTP/recovery fallbacks but TOTP-only users were not, a design asymmetry that appeared as a report; consider what recovery exists *before* assuming the fallback is a bug, and report only when the fallback defeats the claimed protection.

### 6. SSO and linking

- Social login onto an existing account by **verified-email match** gives access to an account that has passkeys, with no passkey prompt (see `protocols/oauth`, `account_takeover`). Reverse: a passkey can be added while the user is logged in only via an IdP session with no re-authentication.
- An unverified-email IdP (custom OIDC) claims the victim's email, the app auto-links, passkeys are bypassed.
- IdP says "MFA performed" (`amr`, `acr` claims) and the RP skips its own passkey: check who is trusted to assert the factor.
- Registering a passkey during an OAuth flow's `state` handling, or in a `postMessage` popup: CSRF/handoff races. See `postmessage_and_window_attacks`.

### 7. Client-side attacks on the ceremony (needs XSS or a hostile extension)

XSS on the RP origin can call `navigator.credentials.create/get` (the user still has to touch the authenticator, but a lure such as a fake "confirm" dialog can get them to), wrap it to capture the signed assertion, register the attacker's own authenticator through the page, or intercept responses from the page's own `fetch` for replay when challenge reuse exists. A malicious or compromised browser extension can replace `navigator.credentials` and hijack passkey registration/login on every site (publicly described by SquareX at DEF CON 2025; not in the report library). Do not report extension-only attacks without a product-side flaw; **do** report XSS where challenges/registration are replayable, and where passkey enrolment needs no recent re-auth (1).

### 8. Conditional UI / autofill

- `mediation:"conditional"` login pages issue options **before** the username is known: check that the options endpoint is not creating per-user state or leaking existence (`allowCredentials` empty is correct for discoverable flows).
- Autofill passkey sign-in with the same challenge for every visitor (global static challenge) = replay.
- The login page must still reject non-discoverable attempts correctly, and the `userHandle` must be required in discoverable mode (see userHandle probe).
- UI redress: the passkey picker is browser UI, but pages can trigger it on load; check for missing `userVerification` preference leading to silent UP-only logins on shared computers.

### 9. Counters, cloning, backup flags

Per the spec, a signature counter that does not increase signals a cloned authenticator; synced passkeys deliberately return 0. Findings are limited to: RP trusts the counter in a way that locks out victims (DoS) or ignores it entirely for hardware keys the RP *claims* to treat as non-cloneable; BE/BS (backup eligible/state) flags not stored, so a hardware-key-only policy accepts a synced software passkey (`attestation`/AAGUID policy bypass). Mostly informative unless the product sells a hardware-only guarantee.

## Bypasses (making a rejected verification pass)

- Parser differentials in `clientDataJSON`: duplicate keys (`origin` twice), key order, whitespace, unicode escapes, trailing bytes, `challenge` as a different base64 alphabet (std vs url-safe, padding). Libraries that regex the raw JSON instead of parsing it accept `"origin":"https://evil","x":"origin":"https://target.com"`.
- Base64 variants of `credentialId` (padding/case): the DB lookup normalises, the allow-list check does not, or the reverse.
- Content-type games to evade CSRF defences on verify endpoints (`text/plain` JSON).
- Parameter shadowing: `userId`, `username`, `user_id`, `userHandle` in body, query and path disagree; the auth lookup uses one and the session creation another (like the Snapchat `otp/logout` case in `session_management`).
- Race: two verify requests with the same challenge in a single packet (`race_conditions`): the used-challenge delete is not atomic, so both succeed (counter regressions or duplicate sessions).
- Failing open: oversized `attestationObject`, wrong CBOR types, empty `signature` or missing `authenticatorData` that throws inside a try/except whose fallback sets `verified = True`. Always send malformed bodies to the verify endpoints and read the status codes.

## Tooling in Baz's sandbox

### A. Python soft authenticator (best for server-side verification tests)

The server only checks bytes; it does not know whether a real authenticator made them. With `cryptography` (installed in the sandbox venv) you can mint registrations and assertions with **any** origin, rpIdHash, flags and counter, which a real browser will never produce. Register with `fmt:"none"`.

```python
import os, json, hashlib, base64, struct
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def cbor(o):
    def head(t, n):
        if n < 24: return bytes([t << 5 | n])
        if n < 256: return bytes([t << 5 | 24, n])
        return bytes([t << 5 | 25]) + struct.pack(">H", n)
    if isinstance(o, int): return head(0, o) if o >= 0 else head(1, -1 - o)
    if isinstance(o, bytes): return head(2, len(o)) + o
    if isinstance(o, str): e = o.encode(); return head(3, len(e)) + e
    if isinstance(o, dict): return head(5, len(o)) + b"".join(cbor(k) + cbor(v) for k, v in o.items())
    raise TypeError(type(o))
class Soft:
    def __init__(s, rp_id, origin):
        s.rp, s.origin, s.n = rp_id, origin, 0
        s.key = ec.generate_private_key(ec.SECP256R1()); s.cred = os.urandom(32)
    def _cd(s, typ, ch, origin): return json.dumps({"type": typ, "challenge": ch, "origin": origin or s.origin, "crossOrigin": False}).encode()
    def create(s, challenge, flags=0x45, origin=None, rp=None):      # UP|UV|AT; fmt none
        nums = s.key.public_key().public_numbers()
        cose = cbor({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
        auth = hashlib.sha256((rp or s.rp).encode()).digest() + bytes([flags]) + struct.pack(">I", 0) \
             + bytes(16) + struct.pack(">H", len(s.cred)) + s.cred + cose
        return {"id": b64u(s.cred), "rawId": b64u(s.cred), "type": "public-key",
                "response": {"clientDataJSON": b64u(s._cd("webauthn.create", challenge, origin)),
                             "attestationObject": b64u(cbor({"fmt": "none", "attStmt": {}, "authData": auth}))}}
    def get(s, challenge, flags=0x05, origin=None, rp=None, handle=None, count=None, typ="webauthn.get"):
        s.n = count if count is not None else s.n + 1
        cd = s._cd(typ, challenge, origin)
        auth = hashlib.sha256((rp or s.rp).encode()).digest() + bytes([flags]) + struct.pack(">I", s.n)
        sig = s.key.sign(auth + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        r = {"clientDataJSON": b64u(cd), "authenticatorData": b64u(auth), "signature": b64u(sig)}
        if handle is not None: r["userHandle"] = b64u(handle)
        return {"id": b64u(s.cred), "rawId": b64u(s.cred), "type": "public-key", "response": r}
```

Flow with `requests`: GET/POST register options -> read `challenge` (base64url) -> `soft.create(challenge)` -> POST the object to register verify (field names vary: `credential`, `attestation`, `response`; copy the shape from a browser capture) -> repeat for login with `soft.get`. Then loop the mutation table: `origin="https://evil.example"`, `rp="evil.example"`, `flags=0x01`/`0x00`, `count=0`, `handle=b"<victim id>"`, `typ="webauthn.create"`. A plain 200/session cookie on a mutated assertion is the finding; compare with the unmutated baseline each time. If the server insists on a specific attestation or AAGUID the soft device fails registration; then register with the real browser flow (B) and replay/mutate only the assertions (signature covers the mutation, so for `userHandle`, `origin`-in-body fields, and challenge/replay tests you can still re-sign using the key if you control it, or replay as-is).

### B. Real browser ceremony with a virtual authenticator

Chromium implements `WebAuthn.*` over CDP. The sandbox's `devtools` tool is the chrome-devtools MCP and has no raw `send` method, so pick one:
1. **Page-level shim (works through `devtools(tool="navigate_page", arguments={"type":"reload","initScript": ...})` or an init script):** wrap `navigator.credentials.create/get` to log `options` and responses, and let your Python code consume what the browser produced. Captures `challenge`, `rpId`, `allowCredentials`, `userVerification`, and the full response for replay. Minimal logger:
   ```js
   (()=>{const b=x=>btoa(String.fromCharCode(...new Uint8Array(x.buffer||x)));const c=navigator.credentials;window.__wa=[];
   for(const k of ['create','get']){const f=c[k].bind(c);c[k]=async o=>{const p=o.publicKey||{};
     __wa.push({k,o:{ch:b(p.challenge),rp:p.rpId||(p.rp&&p.rp.id),uv:p.userVerification,att:p.attestation,allow:(p.allowCredentials||[]).length,user:p.user&&b(p.user.id),med:o.mediation}});
     const r=await f(o);__wa.push({k:k+'.resp',id:r.id,cd:b(r.response.clientDataJSON)});return r;}}})()
   ```
   Read it with `browser_evaluate(function="() => JSON.stringify(window.__wa)")`.
2. **A real virtual authenticator** uses raw CDP. The scan's own Chromium already listens at `http://127.0.0.1:9222` inside the sandbox (the same browser your `browser_*` tools drive, logged in, through the scan proxy). From Python with `websockets` (installed): `GET http://127.0.0.1:9222/json` -> pick your tab's page target (match its `url`) -> its `webSocketDebuggerUrl`; send the commands below to that page, then do the registration/login in your normal tab. (Only if you need a clean profile, start a second `chromium --headless=new --remote-debugging-port=9333 --user-data-dir=/tmp/wa-prof` with the sandbox proxy flags.) Send
   ```json
   {"id":1,"method":"WebAuthn.enable","params":{"enableUI":false}}
   {"id":2,"method":"WebAuthn.addVirtualAuthenticator","params":{"options":{"protocol":"ctap2","transport":"internal","hasResidentKey":true,"hasUserVerification":true,"isUserVerified":true,"automaticPresenceSimulation":true}}}
   ```
   `WebAuthn.getCredentials`, `WebAuthn.addCredential`, `WebAuthn.setUserVerified`, `WebAuthn.setAutomaticPresenceSimulation` (set `isUserVerified:false` to test UV enforcement; `hasUserVerification:false` and `hasResidentKey:false` to emulate a plain U2F key). Use `Page.navigate`, `Runtime.evaluate` (`awaitPromise:true`) to run `navigator.credentials.create/get` and fetch the target's verify endpoints yourself. Credentials created this way can be exported with `getCredentials` (private key bytes), then fed into the soft-authenticator code to re-sign mutated assertions.
3. Alternative without CDP: develop and test against the local PoC page only: `python3 -m http.server 8088 -d /workspace/pocs` shows attacker-page flows (iframe/permissions-policy, cross-origin `get`); remember a real RP ID needs a matching origin, so you cannot run an attacker page for `target.com` from `127.0.0.1`.

Everything else: `curl -s -H 'Content-Type: application/json' -d @body.json`, `interactsh-client` for any URL-fetching fields in metadata (`attestation` metadata services, logo URLs), the proxy history for diffing real vs mutated verify requests, `search_disclosed_reports(query="webauthn")`. White-box: grep the code for `verifyRegistrationResponse|verifyAuthenticationResponse|expectedOrigin|expectedRPID|requireUserVerification|credentialID|userHandle|counter|signCount|authenticatorData`, then check each argument is set from server state, not from the request.

## Proof standard

- **Backdoor registration:** victim session only -> register key -> clean-jar login as victim with the attacker key; show no re-auth/notification; show it survives a password change.
- **Server-side check missing:** baseline accepted request next to the mutated accepted request (same endpoint, one field changed), plus the resulting authenticated call (`GET /api/me` returning the victim identity). Name which spec step is skipped.
- **Wrong-user login:** victim identity returned from the session created by your credential; state exactly which field decided the user (credential ID, `userHandle`, body `username`).
- **Downgrade/fallback:** show that the passkey-protected account is entered via a path that did not ask for the passkey, start to finish.
- No third-party accounts; use two own accounts. Do not enrol keys on real user accounts; do not brute force any recovery codes.

## Triage reality

- Informative or N/A: attestation `none`/direct policy, passkeys synced via cloud, lack of attestation verification when the product does not promise hardware keys, `signCount` 0 for synced passkeys, "UV discouraged" by default, missing `Permissions-Policy`, WebAuthn not enforced for users who never enrolled one, anything needing a malicious browser extension.
- Medium: UV flag not enforced when the site requests it (Nextcloud #924393, rated medium), passkeys surviving user deletion/id reuse (#1202590), enrolment without re-auth where an existing session is realistically stolen, challenge replay with a concrete capture path, missing notifications as a hardening ask.
- High/critical: wrong-user login (userHandle/credential confusion, unchecked origin or rpId letting an attacker's own credential sign in as the victim), unauthenticated registration onto a victim account, fallback/recovery path that ignores the passkey for accounts that enforce it, CSRF registration with attacker-controlled `user.id`.
- Expect few duplicates on library-level logic bugs but many on "fallback exists": programs usually accept fallbacks by design unless the account/org explicitly enforced passkeys or the fallback bypasses another stated control.

## Tells from disclosed reports

(The library holds only a handful of passkey-specific reports; the rest are the credential lifecycle bugs they sit next to.)

- **UV not enforced:** Nextcloud passwordless WebAuthn asked for a PIN but never set `userVerification` nor checked the UV flag, so a stolen NFC key logged in without its PIN (#924393, medium, same bug as Microsoft's). Always test `flags` with UV cleared.
- **Credential outlives the user:** WebAuthn credentials were not removed on user deletion; a new user given the same id could be logged into by the old key (Nextcloud #1202590, medium). Combine with registrations that let you choose a username/id you can recycle; also test the same for org/seat removal.
- **Enrolment-related notifications and recovery:** Legal Robot added emails for U2F enable/disable and recovery-code use after a report (#251526); another showed U2F users offered TOTP and recovery fallbacks while TOTP-only users had no recovery link (#249346), and a mail wrongly claimed 2FA stayed active because a security key existed (#259416). Fallback and messaging logic is where assumptions about "which factors exist" go wrong.
- **CSRF on adjacent credential endpoints:** Login.gov personal-key regeneration (the recovery factor next to security keys) via a GET link (#263498). Check every credential-changing GET/POST (rename, delete, regenerate recovery) for token and re-auth requirements.
- **Sessions, tokens and cookies around passkey login:** the sessions a passkey login mints are ordinary sessions; all lifecycle bugs in `session_management` apply (no rotation at login, survive credential removal, refresh tokens that outlive passkey deletion).
- **SSO account merging:** unverified-email IdP claims and OAuth account linking bypass whatever passkey the victim added (see `protocols/oauth`, `account_takeover`).
- **Spec-level detail seen in public research, not the report library:** Proofpoint's 2025 AiTM downgrade of passkey-enabled sign-in by spoofing an unsupported browser; SquareX's 2025 browser-extension hijack of `navigator.credentials`; both are about forcing or replacing the ceremony, not breaking the crypto.
