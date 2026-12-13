---
name: authentication-jwt
description: JWT and OIDC security testing covering token forgery, algorithm confusion, and claim manipulation
---

# Authentication / JWT / OIDC

JWT/OIDC failures often enable token forgery, token confusion, cross-service acceptance, and durable account takeover. Do not trust headers, claims, or token opacity without strict validation bound to issuer, audience, key, and context.

## Attack Surface

- Web/mobile/API authentication using JWT (JWS/JWE) and OIDC/OAuth2
- Access vs ID tokens, refresh tokens, device/PKCE/Backchannel flows
- First-party and microservices verification, gateways, and JWKS distribution

## Reconnaissance

### Endpoints

- Well-known: `/.well-known/openid-configuration`, `/oauth2/.well-known/openid-configuration`
- Keys: `/jwks.json`, rotating key endpoints, tenant-specific JWKS
- Auth: `/authorize`, `/token`, `/introspect`, `/revoke`, `/logout`, device code endpoints
- App: `/login`, `/callback`, `/refresh`, `/me`, `/session`, `/impersonate`

### Token Features

- Headers: `{"alg":"RS256","kid":"...","typ":"JWT","jku":"...","x5u":"...","jwk":{...}}`
- Claims: `{"iss":"...","aud":"...","azp":"...","sub":"user","scope":"...","exp":...,"nbf":...,"iat":...}`
- Formats: JWS (signed), JWE (encrypted). Note unencoded payload option (`"b64":false`) and critical headers (`"crit"`)

## Key Vulnerabilities

### Signature Verification

- RS256→HS256 confusion: change alg to HS256 and use the RSA public key as HMAC secret if algorithm is not pinned
- "none" algorithm acceptance: set `"alg":"none"` and drop the signature if libraries accept it
- ECDSA malleability/misuse: weak verification settings accepting non-canonical signatures

### Header Manipulation

- **kid injection**: path traversal `../../../../keys/prod.key`, SQL/command/template injection in key lookup, or pointing to world-readable files
- **jku/x5u abuse**: host attacker-controlled JWKS/X509 chain; if not pinned/whitelisted, server fetches and trusts attacker keys
- **jwk header injection**: embed attacker JWK in header; some libraries prefer inline JWK over server-configured keys
- **SSRF via remote key fetch**: exploit JWKS URL fetching to reach internal hosts

### Key and Cache Issues

- JWKS caching TTL and key rollover: accept obsolete keys; race rotation windows; missing kid pinning → accept any matching kty/alg
- Mixed environments: same secrets across dev/stage/prod; key reuse across tenants or services
- Fallbacks: verification succeeds when kid not found by trying all keys or no keys (implementation bugs)

### Claims Validation Gaps

- iss/aud/azp not enforced: cross-service token reuse; accept tokens from any issuer or wrong audience
- scope/roles fully trusted from token: server does not re-derive authorization; privilege inflation via claim edits when signature checks are weak
- exp/nbf/iat not enforced or large clock skew tolerance; accept long-expired or not-yet-valid tokens
- typ/cty not enforced: accept ID token where access token required (token confusion)

### Token Confusion and OIDC

- Access vs ID token swap: use ID token against APIs when they only verify signature but not audience/typ
- OIDC mix-up: redirect_uri and client mix-ups causing tokens for Client A to be redeemed at Client B
- PKCE downgrades: missing S256 requirement; accept plain or absent code_verifier
- State/nonce weaknesses: predictable or missing → CSRF/logical interception of login
- Device/Backchannel flows: codes and tokens accepted by unintended clients or services

### Refresh and Session

- Refresh token rotation not enforced: reuse old refresh token indefinitely; no reuse detection
- Long-lived JWTs with no revocation: persistent access post-logout
- Session fixation: bind new tokens to attacker-controlled session identifiers or cookies

### Transport and Storage

- Token in localStorage/sessionStorage: susceptible to XSS exfiltration; cookie vs header trade-offs with SameSite/CSRF
- Insecure CORS: wildcard origins with credentialed requests expose tokens and protected responses
- TLS and cookie flags: missing Secure/HttpOnly; lack of mTLS or DPoP/"cnf" binding permits replay from another device

## Advanced Techniques

### Microservices and Gateways

- Audience mismatch: internal services verify signature but ignore aud → accept tokens for other services
- Header trust: edge or gateway injects X-User-Id; backend trusts it over token claims
- Asynchronous consumers: workers process messages with bearer tokens but skip verification on replay

### JWS Edge Cases

- Unencoded payload (b64=false) with crit header: libraries mishandle verification paths
- Nested JWT (JWT-in-JWT) verification order errors; outer token accepted while inner claims ignored

## Special Contexts

### Mobile

- Deep-link/redirect handling bugs leak codes/tokens; insecure WebView bridges exposing tokens
- Token storage in plaintext files/SQLite/Keychain/SharedPrefs; backup/adb accessible

### SSO Federation

- Misconfigured trust between multiple IdPs/SPs, mixed metadata, or stale keys lead to acceptance of foreign tokens

## Chaining Attacks

- XSS → token theft → replay across services with weak audience checks
- SSRF → fetch private JWKS → sign tokens accepted by internal services
- Host header poisoning → OIDC redirect_uri poisoning → code capture
- IDOR in sessions/impersonation endpoints → mint tokens for other users

## Testing Methodology

1. **Inventory issuers/consumers** - Identity providers, API gateways, services, mobile/web clients
2. **Capture tokens** - Access and ID tokens for multiple roles; note header, claims, signature
3. **Map verification endpoints** - `/.well-known`, `/jwks.json`
4. **Build matrix** - Token Type × Audience × Service; attempt cross-use
5. **Mutate components** - Headers (alg, kid, jku/x5u/jwk), claims (iss/aud/azp/sub/exp), signatures
6. **Verify enforcement** - What is actually checked vs assumed


## False Positives

- Token rejected due to strict audience/issuer enforcement
- Key pinning with JWKS whitelist and TLS validation
- Short-lived tokens with rotation and revocation on logout
- ID token not accepted by APIs that require access tokens


## Pro Tips

1. Pin verification to issuer and audience; log and diff claim sets across services
2. Attempt RS256→HS256 and "none" first only if algorithm pinning is unclear; otherwise focus on header key control (kid/jku/x5u/jwk)
3. Test token reuse across all services; many backends only check signature, not audience/typ
4. Exploit JWKS caching and rotation races; try retired keys and missing kid fallbacks
5. Exercise OIDC flows with PKCE/state/nonce variants and mixed clients; look for mix-up
6. Try DPoP/mTLS absence to replay tokens from different devices
7. Treat refresh as its own surface: rotation, reuse detection, and audience scoping
8. Validate every acceptance path: gateway, service, worker, WebSocket, and gRPC
9. Favor minimal PoCs that clearly show cross-context acceptance and durable access
10. When in doubt, assume verification differs per stack (mobile vs web vs gateway) and test each

## Tooling

`jwt_tool` (in the sandbox) for every row below; `pyjwt` and `cryptography`
in Python when you need a custom token. Once a forged token works, replay it
with `repeat_request` (`modifications={"headers": {"Authorization": "Bearer <forged>"}}`)
so the exchange is captured for the report.

## Probe → signal (JWT)

Decode first: `jwt_tool <token>` (header `alg`, `kid`, `jku`, `x5u`, claims, `exp`).

| Probe | Command / change | Vulnerable signal |
|---|---|---|
| Signature not verified | change a claim, keep the signature: `jwt_tool <t> -I -pc sub -pv <B_sub>` (no `-S`; `-T` is interactive, do not use it) | accepted |
| `alg: none` | `jwt_tool <t> -X a` (emits `none`, `None`, `NONE`, `nOnE`) | accepted |
| Signature stripped | `jwt_tool <t> -X n` (null signature) | accepted |
| Blank HMAC key | `jwt_tool <t> -X b` | accepted |
| Psychic signature (Java 15-18 ECDSA, CVE-2022-21449) | `jwt_tool <t> -X p` on `ES256/384/512` tokens | `r=s=0` signature accepted |
| Weak HMAC secret | `jwt_tool <t> -C -d /opt/wordlists/passwords/jwt-secrets.txt`, or `john --wordlist=/opt/wordlists/passwords/jwt-secrets.txt --format=HMAC-SHA256 t.txt` | secret recovered → forge any user |
| RS→HS key confusion | `jwt_tool <t> -X k -pk public.pem` (public key from `/jwks.json`, `/.well-known/jwks.json`, TLS cert; no JWKS published? two RS256 tokens let you derive it: the sig2n technique, `gcd(s1^e - m1, s2^e - m2)` in Python) | HS256 token signed with the public key accepted |
| `kid` path | `jwt_tool <t> -I -hc kid -hv ../../../../../../dev/null -S hs256 -p ""` | accepted: key read from a file you chose |
| `kid` injection | `kid: x' UNION SELECT 'baz'-- -` then `-S hs256 -p baz`; `kid: $(id)` | accepted / SQLi / command error |
| `jku`/`x5u` | first point it at an interactsh URL: a fetch proves the server follows it (SSRF at minimum); then `jwt_tool <t> -X s -ju https://<your server>/jwks.json` | your key fetched and the forged token accepted |
| Embedded `jwk` | `jwt_tool <t> -X i` | self-signed token accepted |
| Whole matrix | `jwt_tool -t https://t/api/me -rh "Authorization: Bearer <t>" -M at -cv "<value only in A's /me>"` | rows marked as accepted; re-check each by hand |
| Claims | `exp` far past, missing `aud`/`iss` checks, token from another app/tenant | accepted |
| Revocation | use token after logout / password change | still valid |

## Probe → signal (sessions and login)

| Probe | Vulnerable signal |
|---|---|
| Session id unchanged across login | fixation |
| Session/cookie valid after logout or password reset | no invalidation |
| Login response differs for valid vs invalid usernames (message, timing, status) | enumeration (usually low) |
| Login/OTP endpoints accept unlimited attempts | brute-force path (prove with a bounded sample — `weak_password_detection`) |
| Alternate login paths (mobile API, SSO, magic link, legacy) | weaker checks (`mfa_bypass`) |
| Response manipulation on login (`success:false`→`true`) | only counts if subsequent API calls succeed |

## Real-world patterns

`search_disclosed_reports(query="jwt <issue>")`, `query="session not invalidated"`, `vuln_class="authentication"`:

- HackerOne #745324 — account takeover via a leaked session cookie ($20,000).
- Snapchat #921780 — any user could log in as another through OTP login/logout endpoints.
- Flickr #1342088 — account takeover through the AWS Cognito API.
- Slack #737140 — mass session theft via request smuggling.

## Proof standard (Baz)

- Forged/altered token and an authenticated request returning a **different** account's data (your second account), with the original token as baseline.
- For secret cracking: the recovered secret's first/last characters only, and a forged token for your own second account.
- Name the binding that failed (alg, kid/jku/x5u/jwk key selection, `aud`/`iss`, ID-vs-access token, refresh rotation) and keep both requests identical except for the token.

## Triage reality

- Low/informative: tokens without `exp` but revoked server-side, long-lived sessions alone, username enumeration on login.
- Critical: signature bypass, cracked secret, key confusion, forging another user's session.
## Tells from disclosed reports
- **Weak or default signing secrets** for Flask, Redash, Rails and JWT HS256 forged sessions as any user (full compromise). Algorithm confusion (8x8 `connect`, $1.3k).
- **Missing signature verification** in OIDC or ID4me plugins (Nextcloud $2.5k).
- **Leaked internal JWTs** (gitlab-workhorse, $10k), and JWTs exposed to the wrong role in integrations (HackerOne Jira plugin, $3k).
- **Old API versions verify differently.** 8x8's `v1` API accepted HS256 tokens signed with the RSA public key, while newer versions pinned the algorithm. Replay every forged token (alg confusion, `none`, `kid` tricks) against each API version and each service that reads the same token.
- **Unsigned or merely decoded tokens.** Registration/login endpoints that take `{azp,email}` from an unsigned JWT (Newspack #2536758), ad consoles that never verified the signature (TikTok Ads, $15k #1328546), and Node middlewares calling `jwt.decode` instead of `verify` (express-laravel-passport #748214; a token-reissue endpoint in authmagic #736522). Change a claim, keep or drop the signature, and send it to every endpoint that accepts the token.
- **Default product secrets.** Artifactory's default join key (32 spaces) is an HMAC key that mints an admin token (R3, #3994056). Flask/Redash `SECRET_KEY` guessed with a wordlist and `itsdangerous` forged a reset link for user id 1 (Urban Company #1380121). Check vendor defaults before cracking.
- **Algorithm configured asymmetric but HS accepted.** Jitsi/prosody accepted HS256 signed with the public key (8x8 #1210502). Always try `-X k` even when the docs say RS256.
- **Another app's or another IdP's token accepted.** A Facebook access token from a different app was valid for Imgur (#101977); Google OAuth on an internal Icinga/monitoring tool skipped the `hd` claim, so any Google account got in (Shopify #143482, then again on a sibling host #194832); Sign in with Apple JWTs were long-lived and irrevocable (Cloudflare $250 #1593413). Test audience/app-id binding and `hd`/tenant claims.
- **Mobile social login trusts the identity the client sends.** Zomato's Google and Facebook mobile logins needed only the email or Facebook ID, and Instacart's iOS Google login did not validate the token (#245408, #202921, #202177). Replay the mobile login call with a victim identifier and no real token.
- **Cognito and BaaS APIs called directly.** The UI blocked an email change, but `cognito-idp UpdateUserAttributes` with the user's own access token worked (Flickr #1342088). Courier's signup rate limit lived in the app, not in Cognito (#947349). Extract pool/client IDs from JS and call the provider API yourself.
- **Session context not bound to the surface.** A low-privilege web-console session ID worked on the admin-only XML-RPC API (#3672641). Cloudflare Access kept a deleted IdP user's access through a preserved JWT (#2122690). A closed or disabled account kept working via a direct upload endpoint (HEY #1020371) or newer REST routes (Mozilla BMO $4k #4000084). Replay one session on each API surface.
- **Server trusts a user/account ID instead of the session.** `user_id` in the OTP/logout calls (Snapchat #921780), an ID header (LINE $3k #1283938), the ID in the URL beating the reset token (TaxJar #1685970), profile-edit with a swapped user id then restored fields (DoD #1627961), and `GET ?signin=<user>` (DoD #2334420). Swap IDs in every auth-adjacent request.
- **Extra login flags.** `"gateway":false->true` plus a victim email skipped the password check (MTN #1709881). Add flags you see anywhere in the app's JS to the login JSON.
- **Nil/empty secret matches NULL columns.** A `bot_key` split on `-1-` produced a nil token that matched rows with a NULL token (Basecamp $2k #3329310). Send empty, missing and truncated token values.
- **NoSQL operators in token and login handlers.** `{"loginToken":{"$regex":".*"}}` (Rocket.Chat critical #1447619) and `{"token":{"$regex":"^a.*"}}` leaking an invite token one char at a time (#1071102). Meteor DDP methods skipped `check` when userId was null (#3611837).
- **SAML.** Signature wrapping (Rocket.Chat critical #3827674), unchecked assertions letting you inject `role=administrator` (OneLogin WP plugin, Uber $10k #136169; #812064), responses replayable until expiry (#888930). An `entityId` with a trailing space duplicated another org and provisioned the user into the attacker's org (Grammarly $10.5k #976603). A JIT-provisioning query scoped wrongly added SAML users to 12 other customers' programs (HackerOne #438306): after an SSO login, check which other tenants you can see.
- **Forward-auth path tricks.** `/public/..%2Fprotected/x` made ingress-nginx `auth-url` send an `X-Original-Url` that started with the allowed prefix, so the auth service returned 204 (Kubernetes #1357948). Okta-fronted `/admin` was protected but `/admin.php` was not (Shopify #1421804); an SSO-gated page returned 200 with a JS redirect, so view-source exposed the GraphQL endpoint (#397130); prepending `__schema` to a private GraphQL operation skipped auth (Enjin $500 #3452015). Try path variants and read the body behind a redirect.
- **Client-side auth gates.** localStorage flags, `loginChk()` JS, a hidden APEX page number (1 to 9), and 302-to-200 response edits on `.aspx` pages let people in or submit as others (GSA #1063298, DoD #1877989, #2354136, #2665879). Real only if a follow-up server call returns data.
- **SSO and OAuth redirect handling.** `String.search(origin)` regex check on postMessage (Digits #129873), wildcard `redirect_uri` plus `next_url` and a logout Referer redirect (Uber #202781), `https://x.dayz.comtest.com` prefix match (Bohemia #405100), `www.google.com.attacker.com` suffix match (Slack #2575), login.gov subdomain prefix (#384289), `next=` params on social-connect endpoints (WakaTime #244958, Gratipay #140432), `///host%2523` in `redirectUrl` (cs.money #905607). Test prefix, suffix, userinfo and encoded-slash variants, then check the Referer on the landing page.
- **Consent and scope params.** `trusted=0&trusted=1` skipped GitLab's consent screen ($5.5k #1148364); changing `administration_id` in the authorize POST gave a limited employee full permissions (Moneybird #135989); replaying `/oauth/authorize` skipped an "unverified email" gate (GitLab $3k #922456); authorization codes survived app revocation or were reusable (Vimeo #57603, Mozilla $2k #3734676).
- **Token/code leaks through side channels.** Reset tokens and OAuth codes landed in Segment/Datadog RUM page URLs (H1 Code #4000185, #4071670), Referer to third parties (instagram-brand #209352), Mandrill click tracking over http (#206650), SVG upload on the same domain (Snapchat $7.5k #265943), `callbackUrl` in a signup email (lemlist #3419636), postMessage to `*` (Semrush #314814), and the invite-delete response (TaxJar #1581240). Grep network logs and third-party calls for tokens.
- **Custom-scheme and deep-link capture.** `shopapp://` OAuth code, `proceed_to` deep link into a native bridge that leaked the bearer (Basecamp $6.3k #1372667), branch.io app.link magic links claimed by a rogue app (Arrive #855618), Android `nc://login` adding an attacker account (Nextcloud #490946).
- **Email normalisation and truncation.** Padding the local part so a `VARCHAR(64/128)` column cuts at `@allowed.com`, or a 4-byte emoji truncating a MySQL utf8 column, passed `auth.email-domains` (Phabricator $1k #2224, $500 #2233, Concrete CMS #4795). Case variants, `U+200B` and trailing-space usernames made duplicate or overwriting accounts (Vine $280 #187714, Revive #3434156, Legal Robot #171337).
- **Unverified email as identity.** Registering the victim's company email without verification let attackers into Zendesk SSO (Trint #734936); a GSuite trial for a non-GSuite domain made Google One Tap accept a victim email (Priceline #671406); a support inbox (`support@`, GitLab `incoming+token@`) received the verification mail for `@company` signup to Slack (#239623, #218230). Linking an external login to an unverified-email account was also forged (Shopify $1.6k #1018489).
- **Pre-auth/pending state reuse.** Zenly returned the same pending session token for the same phone until verified, so the attacker's copy became valid when the victim verified (#1245762). Re-registering a registered or half-completed signup overwrote the password (Starbucks #767829, MapLogin #64626). Changing email mid-verification or racing two email-change requests verified an address you do not own (Algolia #1089205, Malwarebytes #3020733). Enabling 2FA on a pre-registered account locked the real owner out (Cloudflare #1543259).
- **Session and credential lifetime.** Long-poll and API access persisted after password change (VK #337734, #207062), tokens survived email change (Cloudflare #1812705), removed team members kept `/admin` API access (Algolia $400 #156520), a deleted GitHub org member kept a session (GSA #245833), and old cookies lived after an invalid-CSRF logout (H1 #737). Test revocation against each credential type, not just the browser cookie.
- **Weak derivation of "random" tokens.** `md5(email+requester IP)` view tokens (#4043537), `md5(uniqid())` recovery ids (Revive #576504), counter-like base-N session cookies (Vimeo #46109), and a session token returned for a new pending login. Compare several tokens for shared prefixes and attacker-controlled inputs.
- **Exposed default or admin surfaces.** `admin/admin`, `tomcat:tomcat`, RabbitMQ guest, Zookeeper 2181, Atlantis, iDRAC, unauth docker registries and Cisco TelePresence defaults appear in dozens of DoD/Shopify/MTN reports (#753602, #154369, #1267174, #684070, #924487, #1793526). Cheap to try, paid inconsistently.
