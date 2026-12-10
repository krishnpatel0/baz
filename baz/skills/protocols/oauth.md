---
name: oauth
description: OAuth 2.0 and OIDC flow security testing covering redirect manipulation, token leakage, PKCE bypass, and client misconfiguration
---

# OAuth 2.0 / OIDC

OAuth and OIDC failures often enable account takeover, token theft, and cross-client token confusion. Treat every redirect, client identifier, and token exchange as an authorization boundary — not a convenience layer.

## Attack Surface

**Flows**
- Authorization code (with/without PKCE)
- Implicit (legacy), hybrid, device authorization, client credentials
- Refresh token rotation, token introspection, revocation

**Endpoints**
- `/authorize`, `/token`, `/userinfo`, `/introspect`, `/revoke`, `/logout`
- `/.well-known/openid-configuration`, `/jwks.json`
- Dynamic client registration (if enabled)

**Token Types**
- Authorization codes, access tokens, refresh tokens, ID tokens
- Opaque vs JWT formats; reference tokens vs self-contained JWTs

**Client Types**
- Public clients (SPAs, mobile) vs confidential (server-side)
- Multiple redirect URIs, wildcard/pattern matching, custom URI schemes

## Reconnaissance

**Discovery**
```
GET /.well-known/openid-configuration
GET /oauth2/.well-known/openid-configuration
GET /.well-known/oauth-authorization-server
```

Extract: `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, supported `response_types`, `code_challenge_methods_supported`, `grant_types_supported`.

**Client Enumeration**
- Inspect JS bundles, mobile APK/IPA configs, GitHub repos for `client_id`, redirect URIs, scopes
- Check error messages for client validation hints ("invalid redirect_uri", "unregistered client")

## Key Vulnerabilities

### Redirect URI Manipulation

**Open Redirect Chains**
- Register or guess permissive redirect patterns: `https://app.com/callback`, path-prefix only, subdomain wildcards
- Test: append paths, fragments, query injection, `@` tricks, encoded slashes, backslash variants

```
https://app.com/callback.evil.com
https://app.com/callback%2f..%2f@evil.com
https://app.com/callback?next=https://evil.com
com.app://callback  (mobile custom scheme)
```

**Redirect URI Validation Bypasses**
- Trailing slash, case, port, scheme downgrade (`http` vs `https`)
- Path normalization differentials between IdP validator and consuming app
- `redirect_uri` parameter pollution (first vs last wins)
- Wildcard subdomain acceptance: `*.app.com` → register `attacker.app.com` or find dangling subdomain

### Authorization Code Issues

**Code Leakage**
- Codes in URL fragments, Referer headers, browser history, server logs, analytics
- Code replay before expiry; missing one-time-use enforcement
- Code sent to wrong redirect_uri if binding is weak

**Code Injection / Mix-Up**
- Attacker initiates flow, victim completes login, code delivered to attacker's redirect
- Mix-up attack: swap `client_id` between authorize and token steps
- Missing `redirect_uri` binding at token endpoint

### State and Nonce

- Missing, predictable, or reusable `state` → test CSRF on OAuth login (session fixation, account linking); RFC 9700 also permits correctly bound PKCE, or OIDC `nonce`, to provide CSRF protection, so establish whether that protection survives a cross-session callback
- Missing `nonce` in OIDC → ID token injection/replay
- `state` not bound to client session or PKCE verifier

### PKCE Bypass

- `code_challenge_method` downgrade: accept `plain` instead of `S256`
- Missing PKCE requirement on public clients
- `code_verifier` not validated or compared case-insensitively with weak matching
- Authorization code issued without challenge, token endpoint accepts any verifier

### Client Authentication

**Public Client Abuse**
- Token endpoint accepts requests without `client_secret` for confidential clients
- `client_id` only authentication on token/introspection endpoints
- Dynamic registration with attacker-controlled redirect URIs

**Secret Leakage**
- Hardcoded secrets in mobile apps, SPAs, or public repos
- `client_secret` accepted in query string or logged in access logs

### Scope and Token Issues

- Scope escalation: request `admin`/`offline_access`/`openid profile email` beyond app need; server grants all requested scopes
- Public-client refresh tokens neither sender-constrained nor rotated with reuse detection → persistent access; a non-rotating token bound to the client's key is permitted by RFC 9700, so test replay without that key
- Access token accepted across services (missing audience/resource binding)
- Token introspection returns `active:true` without proper auth on introspection endpoint

### OpenID Connect Specific

- ID token accepted as access token at resource servers (token confusion)
- `acr`, `amr`, `auth_time` not validated for step-up requirements
- Userinfo endpoint returns PII without matching access token scope
- `sub` collision across issuers if `iss` not validated

### OAuth Security BCP (RFC 9700)

Authorization servers must support PKCE, public clients must use it, and confidential clients are also recommended to use it. Test challenge stripping and verifier injection across both client types. Resource-owner-password grants must not be used; implicit access-token responses are discouraged because tokens can leak or be replayed. For mix-up defenses, bind the selected issuer and endpoints to the authorization transaction; validate an authorization-response `iss` when that defense is used, rather than merely checking the issuer of a later ID token ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)).

## Advanced Techniques

**"Dirty dancing": stealing codes and tokens from non-happy paths**

Most OAuth flows are safe on the happy path. The code or token leaks when the
flow is pushed onto a path the developers never looked at, and a gadget on that
page hands the URL to the attacker:

1. Break the flow on purpose, so the victim lands on a page that still has the
   `code`/`access_token` in its URL but does not consume it:
   - an invalid or attacker-chosen `state` (the client shows an error page);
   - switch `response_type` (`code` → `code id_token` or `token`) so the
     secret moves to the fragment, which the client page does not expect;
   - switch `response_mode` (`query`, `fragment`, `form_post`, `web_message`);
   - an allowed-but-unexpected `redirect_uri` path on the same origin (an
     article page, a 404 page, a help center on the same host).
2. On the landing page, find a gadget that reads `location` and sends it out:
   - a `postMessage` listener or sender that posts `location.href` to any
     origin (`postMessage(..., "*")`), reachable from an attacker page that
     opened the flow with `window.open`;
   - third-party scripts (analytics, chat widgets) that record the full URL;
   - `window.name` or an iframe the attacker page can still read;
   - Referer to an external resource on that page when the code is in the
     query string.
3. Prove with your own two accounts: the attacker page opens the
   authorization URL for the victim's logged-in session at the IdP, receives
   the code/token through the gadget, and the attacker completes login with it.

Silent-login flows (`prompt=none`) make this zero-click when the victim has a
session at the IdP.

**Referer Leakage**
- Embed authorized redirect as subresource on attacker page; harvest `code` from Referer if policy allows

**Device Flow Abuse**
- Short `user_code`s with weak rate limits: prove the missing limit with a bounded sample on your own flow, never by guessing other users' codes
- User approves attacker-initiated device login

**Account Linking**
- OAuth login links attacker's IdP identity to victim's local account without re-auth
- After any attacker-controlled link, enumerate every identity consumer (provider sign-in, callback, session/token issuance, recovery, authorization). Prove whether the linked identity authenticates as or controls the victim. A stored profile change is not the impact boundary
- Email collision: same email from different IdP providers

## Testing Methodology

1. **Map flows** — Identify all grant types, clients, and redirect URIs in use
2. **Redirect matrix** — For each client, fuzz redirect_uri validation with encoding and parser tricks
3. **CSRF** — Initiate OAuth without `state`; swap sessions mid-flow
4. **PKCE** — Replay codes with wrong/missing verifier; downgrade challenge method
5. **Token exchange** — Swap codes/tokens between clients; test cross-audience acceptance
6. **Mobile/deep links** — Custom schemes, intent filters, universal links hijacking


## False Positives

- Redirect URI rejected consistently across all bypass attempts
- Public client correctly requires PKCE S256 with strict verifier validation
- `state`/`nonce` enforced and bound; CSRF test fails as expected
- Token audience/issuer correctly validated at resource server
- Custom scheme redirects require app ownership proof (verified Android/iOS app links)

## Pro Tips

1. Always capture the full redirect chain including intermediate 302 locations
2. Compare authorize-step and token-step parameter binding (`redirect_uri`, `client_id`, PKCE)
3. Test both web and mobile clients — validation rules often differ
4. Check logout/revocation — tokens may remain valid after "logout"
5. Chain with open redirect or XSS on the legitimate redirect_uri to exfiltrate codes

## Tooling

- **`jwt_tool`** (on `PATH`) for ID tokens and JWT access tokens — full flag table in `authentication_jwt`: `jwt_tool <ID_TOKEN>` to decode, `-X a` alg:none, `-X k -pk pub.pem` key confusion, `-I -pc aud -pv <other-client>` audience swap.
- **curl** — drive the authorize → callback → token chain by hand so you control every parameter (`redirect_uri`, `client_id`, `state`, PKCE `code_challenge`/`code_verifier`) and can test the binding/downgrade cases above. Make a PKCE pair with:
  ```bash
  V=$(python3 -c "import secrets;print(secrets.token_urlsafe(48))")
  C=$(printf %s "$V" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
  ```
- The browser tool for the consent step and for capturing where the code lands (`browser_network_requests` shows the full redirect chain).

Humans often use Burp's **EsPReSSO** (RUB-NDS) SSO extension for flow visualization; it is GUI-only, so prefer manual `curl` + `jwt_tool` in-sandbox.

## Probe → signal (quick)

| Probe | Vulnerable signal |
|---|---|
| `redirect_uri` variants: other path, subdomain, `https://target.com.attacker.tld`, `https://target.com@attacker.tld`, `..%2f`, IDN homograph, extra query/fragment | code/token delivered to a URL you control |
| `redirect_uri` on an allowlisted host with an open redirect | code leaks via the redirect / Referer |
| Remove or reuse `state` | CSRF on the callback — attacker's account linked to the victim (`csrf`, `account_takeover`) |
| `response_type=token` / `id_token` / `code token` switch | token in the fragment reaches a page that leaks it (Reddit #1567186) |
| PKCE: omit `code_verifier`, use `plain`, reuse a code | code redeemable without the verifier |
| Code reuse / long-lived codes | second redemption works |
| Scope upgrade at token exchange | broader scope than consented |
| Email claim trust: IdP account with unverified email = victim's email | login as victim (`account_takeover` pre-account / linking) |
| Client secret in mobile app/JS | impersonate the client (`secret_validation`) |

## Real-world patterns

`search_disclosed_reports(query="oauth <issue>")`:

- pixiv #1861974 — stealing authorization codes via `redirect_uri` ($2,000).
- Semrush #861940 — `redirect_uri` bypass with an IDN homograph leaking access tokens.
- X/Periscope #110293 — insufficient OAuth callback validation leading to account takeover.
- GitLab #922456 — email-verification bypass for OAuth grants enabling takeovers on third parties ($3,000); #1148364 — minting an access token for a targeted user ($5,580).
- Reddit #1567186 — one-click account hijack via `response_type` switch.

## Proof standard (Baz)

- The crafted authorization URL, the victim (your second account) consenting/clicking once in the browser tool, and the code/token arriving at your listener; then one API call with it showing the victim's identity.
- Name the validation gap (redirect_uri binding, `state`, PKCE, audience) and include the full authorize → callback → token chain.

## Triage reality

- Paid: code/token theft, account linking CSRF, IdP email trust → ATO.
- Rejected: `state` missing on a login-only flow without a demonstrated linking/CSRF impact.

## Tells from disclosed reports
- **Code and token theft:** `redirect_uri` path traversal onto a page you control (pixiv $2k), a subdomain on the allow-list leaking its URL (Hostinger marketing subdomain, 1-click ATO), a Host header changing the redirect destination (Periscope), `response_type`/`response_mode` switching plus a postMessage or XSS leak (Reddit Apple sign-in).
- **Unauthenticated dynamic client registration** with any `redirect_uri` (ReadMe OIDC `/oidc/reg`, critical).
- **Trusted-by-default apps skip consent,** so a group owner can mint tokens for a targeted user (GitLab $5.6k).
- **Integration connect flows** with `state` not bound to the user (HackerOne Slack CSRF).
- **Codes reusable or checked against the wrong expiry column** (Taskcluster, $2k). Races on code exchange.
- **Social tokens from other apps accepted** server-side (Reverb Facebook token, full ATO).
