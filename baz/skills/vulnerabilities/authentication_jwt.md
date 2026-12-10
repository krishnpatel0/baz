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
