---
name: mfa_bypass
description: Bypassing 2FA/MFA and OTP verification — step skipping, response and state manipulation, code reuse and leakage, brute force and races, weaker alternate paths
---

# MFA / 2FA / OTP Bypass

An MFA bypass is reportable when an attacker who has the **first factor**
(password, magic link, SSO session) gets a fully authenticated session without
the second factor — or when an OTP that gates a sensitive action (phone change,
payout, signup verification) can be skipped. Prove it on your own account with
MFA enabled.

See `webauthn_passkeys` for passkey/security-key flaws and `session_management` for sessions that survive MFA enrolment.

## Attack surface

| Where OTP/MFA appears | Typical endpoints |
|---|---|
| Login second step | `/login/2fa`, `/mfa/verify`, `/api/auth/otp`, `/sessions/two_factor` |
| Sensitive action step-up | change email/phone/password, add payout, API key creation, delete account |
| Enrolment / disable | `/2fa/enable`, `/2fa/disable`, recovery-code regeneration |
| Recovery | backup codes, "lost device", SMS fallback, support reset, password reset |
| Alternate login paths | mobile API, legacy `/v1/` API, OAuth/SSO login, magic link, API tokens, GraphQL, WebSocket login, "remember this device" cookies |
| Signup / phone verification | OTP at registration or when attaching a phone |

## Detection — probe and signal

Map the flow first: log in with MFA enabled through the browser (or proxy) and
`list_requests` to see every request between password accepted and session
granted. Note which cookie/token exists after step one and what it can already do.

| Probe | Vulnerable signal |
|---|---|
| After step one, call authenticated APIs directly (`/api/me`, `/dashboard`, GraphQL `viewer`) with the step-one cookie/token | data returned — the session is already fully privileged (forced browsing) |
| Skip the MFA page: navigate straight to the post-login URL, or replay the final "session issue" request | logged in |
| Wrong code, then modify the response (`{"success":false}`→`true`, `401`→`200`, `"mfa_required":true`→`false`) in the browser | client proceeds **and** subsequent API calls succeed (client-only checks are only real if the server then grants the session) |
| Empty / null / array / type confusion: `code=`, `code=null`, `"code":[]`, `"code":true`, `"code":0`, `000000`, omit the parameter | accepted |
| Submit a valid code from your **other** account (A's code for V's MFA challenge) | accepted — code not bound to user/challenge |
| Reuse a code that was already used; use a code after 10+ minutes | accepted |
| OTP leaked: inspect the response of "send code", JS bundles, debug headers, WebSocket frames | code value or a hash of it present |
| Brute force: 6-digit code, send ~60 wrong then the right one | no lockout/throttle; or throttle keyed on IP/header (`X-Forwarded-For`) or per-session you can reset by requesting a new challenge |
| Race: send 30–50 guesses in one single-packet burst (see `race_conditions`) | limit counter not atomic — more guesses than the limit accepted |
| "Remember this device" cookie: inspect, transplant into another browser/account | trust token predictable, not user-bound, or not revoked on password change |
| Alternate path: log in via mobile API, OAuth/SSO, magic link, legacy API version, API token | session issued with no MFA |
| Disable 2FA without password or code; disable via CSRF | 2FA turned off (then it's a CSRF/authz bug with MFA impact) |
| Password reset on an MFA account | reset logs you straight in, skipping MFA |
| Enable MFA, check sessions created before | old sessions stay valid (low alone; part of a chain) |
| Recovery codes: count, format, regeneration | short/numeric codes with no rate limit, codes not invalidated after use, old codes still valid after regeneration |

## Payload table

| Context | Values to try |
|---|---|
| Code field | `""`, `null`, `0`, `000000`, `123456`, `true`, `[]`, `["000000","111111",...]` (array of many guesses in one request), `{"$ne":""}` (NoSQL backends, see `nosql_injection`) |
| Flow flags | `mfa_required=false`, `step=3`, `verified=1`, `remember=1`, `"type":"backup"` / `"method":"sms"` switch to a weaker method |
| Rate-limit keys | `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, new `challenge_id` per batch, case/whitespace variants of the username |

More variants: `search_payload_reference(query="2fa bypass", topic="account_takeover")`.

## Real-world patterns

`search_disclosed_reports(query="2fa bypass", vuln_class="authentication")` or
`query="otp response"`. Public examples:

- Snapchat #921780 — any user logged in as another through OTP login/logout endpoints.
- Glassdoor #897385 — blank code accepted.
- HackerOne #2598548 — 2FA bypassed through a race condition; #418767 — 2FA requirement skipped through an embedded submission form; #587910 — 2FA disabled without the password.
- MTN #2635315 — OTP returned in the API response.
- inDrive #2588329 — phone-change OTP flaw led to takeover of any phone number.

## Proof standard

- Your own account with MFA **enabled** (screenshot of the settings page), then: first factor only → authenticated request that returns account data or performs a protected action, **without** a valid second factor.
- For brute force: the bounded run (attempt count, timing, final success), not a projection. State the code space and what rate the server allowed.
- For leakage: the response containing the code next to the code received by SMS/email.
- For alternate paths: same account, both paths side by side — one demands MFA, one doesn't.
- Record the chain as `evidence_steps` so it re-runs at filing.

## Anti-patterns

- Response manipulation that only changes what the UI shows. If the next API call fails, there is no bypass.
- "MFA not enforced" on a site where MFA is optional and you didn't enable it.
- Reporting missing rate limit with no evidence beyond a few requests, or projecting brute-force time without running a bounded sample.
- Previously-issued sessions surviving MFA enrolment, filed as high. It's a hardening issue unless chained.
- Bypassing MFA on an account you don't own, or hammering SMS sending (cost and harassment to real numbers). Use your own phone/email.

## Tells from disclosed reports
- **Alternate doors skip the 2FA requirement:** the embedded submission form (HackerOne $10k), the API, the mobile app, OAuth logins.
- **The "email" MFA mode** let a trusted device skip MFA (Grammarly $2.5k).
- **2FA plus email change** let an attacker hold an account for a not-yet-registered user (Drugs.com 2025).
- **OTP weaknesses:** default `0000`, no attempt limit on 6-digit codes, codes reusable across sessions, verification on a separate skippable step.
- **Login-type flags skip the 2FA hook.** Rocket.Chat's 2FA handler returned early when the login argument `cas` was set, or for `resume`/`proxy` login types (#1448268). Send every login-method or provider flag you find and see which skips the second step.
- **Enrolling a second factor at login bypasses the first.** Nextcloud's `/login/setupchallenge` let a password-only user register a new 2FA provider and walk in (#722748). If the second-factor page offers "set up another method", try it with a throwaway factor.
- **Fail-open provider.** If a 2FA provider app fails to load after an upgrade, 2FA is skipped for everyone (Nextcloud #317711). WebAuthn passwordless did not enforce `userVerification`, so a PIN-protected key logged in without the PIN (#924393).
- **Parameter in the OTP step overrides the session user.** GitLab's OTP-step POST accepted `user[login]=victim`, so own password plus victim's code won (#128085). Add the identity field you see in the first step to the second step, and the reverse: 2FA linking by victim ID then `/api/2fa/verify` with ID+code only (Helium #810880).
- **Unbound or reusable codes.** The SMS code shown at enrolment worked forever for login (WordPress.com #67660); older new-device confirmation codes still worked after a newer one was issued (Coinbase $100 #30238); TOTP codes were accepted 90s or more after issue (H1 #2529780, #2588810); backup-code login responses replayed after the victim disabled 2FA (Basecamp #1485788). Request two codes and use the first.
- **Throttle applies only to the redirect.** After 3 wrong codes the UI 302ed to the start, but later attempts were still evaluated (SingleStore #3329361); 2FA on a reset page was unlimited (Slack #121696); random timeouts under fast wrong attempts opened a bypass (TikTok #1747978); a 4-digit profile-edit OTP had no limit (Grab #202425). Watch whether the success path still answers after a "lockout".
- **Mobile or other API path not throttled.** Slack's web 2FA was limited, but iOS `/api/auth.signin` with a `pin` param was not ($500 #165727). Resend plus a 3-attempt cap makes a fresh 4-digit space each time (Grab #205000).
- **Step-up not bound to the session.** Shopify's enable-2FA flow skipped the password re-prompt when a request from another account was swapped in ($500 #124845); account deletion took the password but no 2FA (Mozilla FxA $1k #2197244); internal transfers with `transaction[to]=external id` skipped send-2FA (Coinbase $1k #10554); password-confirm modals for backup codes/profile were unthrottled (Nextcloud #1842114, Omise #1465277, Acronis #827484). List every action behind a re-auth and replay each with only the first-factor session.
- **Social login, account merge and email-change links skip 2FA.** Sign in with Apple with a matching email (Cloudflare $1k #1593404), LinkedIn merge-accounts (#1842183), email-change confirmation link logging in (Rocket.Chat #1701378), Instagram reset, and VK's `login.vk.com ?act=grant_access` hash with no expiry or 2FA binding ($1k #163834, $300 #316078).
- **Cookie/page-state bypasses.** Deleting the `bb_refresh`-style pre-2FA cookie and refreshing logged in (Drugs.com #2315420); a sibling subdomain served data to a session that had not entered 2FA (cs.money #1080839); GxSession-style endpoints minted sessions on visit (DoD #2414707).
- **OTP shown to the client.** OTP in the API response (MTN #2635315, #2633888), in the verification email content plus a debug mode (#1080901), reset token or temp password in the response (Uber $10k #173551, DoD #2194928), and OTP verify responses accepting an extra attacker-supplied `msisdn` (MTN #2762462).
- **2FA update that trusts a client-supplied secret.** The HackerOne 2FA update mutation accepted an attacker's `totp_secret` and an OTP generated from it, with no check of the current second factor (#1139535). Replace the factor on any session-only "change authenticator" call.
- **Enabling another login method turns 2FA off.** Turning on Google Apps login silently disabled 2FA for the account (Shopify #178293, $1500), and GitLab's ROPC `/oauth/token` grant skipped the new-IP email verification (#2676025). After toggling every sign-in option, re-check what the login still demands.
- **Invites and collaborator flows skip the org's 2FA requirement.** A collaborator invite let a user in without the program's mandatory 2FA (HackerOne #2575079), like the embedded submission form (#418767). Run each onboarding path against a 2FA-required org.
- **Response edits that did count.** Only where the next call succeeded: `status false->true` on an admin login (UPS #1490470, #1539426), skipped email verification (Enjin #2312320), signup OTP step (#77330), reset OTP (Mars #3228888). Pair the edit with an authenticated read.
