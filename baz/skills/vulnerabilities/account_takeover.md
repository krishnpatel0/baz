---
name: account_takeover
description: Account takeover through password reset, email/phone change, signup and identity linking, session handling and chained client-side bugs, proven on attacker-owned accounts
---

# Account Takeover (ATO)

ATO is an outcome, not a single bug: the attacker ends up authenticated as the
victim. Programs pay it as critical when it needs no victim interaction or one
click, and as high when it needs a realistic victim action. Your job is to find
the weakest identity transition on the target and prove it end to end on a
second account you own.

Work with two accounts you control: **attacker** (A) and **victim** (V), with
two mailboxes you can read. Never touch a real user's account.

## Attack surface — every place identity changes hands

| Flow | Where to look | Why it breaks |
|---|---|---|
| Password reset | `/forgot`, `/password/reset`, `/api/*/password_reset/start`, mobile API variants | token generation, delivery, binding to the account, expiry |
| Email / phone change | profile settings, `PATCH /api/me`, GraphQL `updateUser` | no re-auth, no confirmation of the *old* address, confirmation link bound to the wrong user |
| Signup / invite / verify | `/signup`, `/invite/accept`, `/verify-email` | pre-account hijack, unverified email trusted by SSO, invite token reuse |
| Social / SSO linking | "Connect Google/Apple/GitHub", SAML/OIDC login | email claim trusted without `email_verified`, linking via CSRF, account merge by email |
| Session | cookies, JWT, refresh tokens, "remember me", logout | fixation, no rotation on login/privilege change, tokens surviving password reset |
| Recovery | security questions, SMS/OTP, support chat, backup codes | guessable, brute-forceable, leaked in response |
| Client-side chains | XSS, CSRF, open redirect, CORS, postMessage, request smuggling, cache deception | stealing a token/cookie/code that is itself an account credential |

## Detection — probe and signal

### Password reset

| Probe | Vulnerable signal |
|---|---|
| Request reset for V with `Host: attacker.tld` (also `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `Forwarded: host=`, absolute-URI request line, duplicate `Host`) | email V receives links to `attacker.tld/...token=` — token delivered to you on click (see `header_injection` skill) |
| Body/param pollution: `email=V&email=A`, `email[]=V&email[]=A`, `{"email":["V","A"]}`, `email=V%0d%0acc:A`, `email=V,A`, `email=A` with `user_id=V` | A's mailbox receives V's reset token, or one token resets V |
| Compare the reset API response to the email | token, OTP or reset URL in the JSON/HTML response, a header, or a redirect `Location` |
| Request two tokens for A, compare | sequential, timestamp-based, short, or `md5(email+time)`-shaped (see `insecure_randomness` skill) |
| Use A's token with V's identifier (`/reset?token=A_TOKEN&email=V`, or change `user_id` in the final submit) | password of V changes — token not bound to account |
| Reuse a used token; use a token after 24h; use token after password change | accepted — reuse/expiry broken (low alone; part of a chain) |
| Reset page loads third-party scripts/images, then click a link out | token in `Referer` to third parties (rate only if a third party really receives it) |
| OTP-style reset (4–6 digits) | no lockout/rate limit across ~100 attempts, or limit keyed on a header/IP you can rotate (see `race_conditions`, `weak_password_detection`) |
| Unicode / case: register `vícti m@`, `Victim@`, `victim@target.com ` (trailing space), punycode domain | reset or login for your lookalike resolves to V's account after normalization |

### Email / phone change

| Probe | Vulnerable signal |
|---|---|
| Change A's email to an address you control without the current password | accepted — needs one more weakness (CSRF/XSS/session theft) to become ATO |
| Change email via CSRF (no token, `SameSite=None`, or method override `_method=PATCH` on GET) | V's email becomes yours after V visits your page → reset → ATO |
| Start change to new address, confirm link arrives — open it while logged in as a different user, or alter `user_id` / `email` in the confirm request | confirmation applies to the wrong account |
| Change email to V's address (already registered) | account merge, or V's address now owned by A |
| Old session after email/password change | still valid — persistence after victim recovers |

### Signup, verification, linking

| Probe | Vulnerable signal |
|---|---|
| **Pre-account takeover**: sign up with V's email + password (unverified), then V signs up via SSO with the same email | the two merge and A's password still logs in |
| Sign in with an IdP that lets you set an unverified email (custom OIDC, some enterprise IdPs, self-hosted Keycloak/Auth0 tenants) equal to V's email | logged in as V — app trusts `email` without `email_verified` (see `protocols/oauth`) |
| Link a social account via CSRF on the "connect" callback (missing `state`) | V's account linked to A's social identity → A logs in as V |
| Verify-email endpoint with token for A but `email=V` | V's address marked verified for A |
| Invite accept with a used/other-org invite token | joins the org as the invited user/role |

### Session

| Probe | Vulnerable signal |
|---|---|
| Set a session cookie before login (`Set-Cookie` via subdomain, URL `;jsessionid=`), log in | same session id after login — fixation |
| Log out, replay old cookie/JWT/refresh token | still works |
| Password reset by V | A's stolen session still valid |
| Cookie scope `Domain=.target.com` | any subdomain XSS/takeover can read or set it |

## Chains that end in ATO (check what you already have)

| You found | Turn it into ATO by |
|---|---|
| Stored/reflected XSS | read a non-HttpOnly token from storage, or call email-change/API with the victim's session; prove by changing V's email in the PoC |
| CSRF on email change, or on social linking | the chain above, end to end |
| Open redirect on an OAuth/SSO allowlisted host | redirect `redirect_uri` through it and capture the `code`/token (see `protocols/oauth`) |
| CORS reflecting arbitrary origin with credentials | read `/api/me` token or CSRF token cross-origin |
| Web cache deception | cache V's `/account` page containing token/API key, fetch it unauthenticated |
| Request smuggling | capture the next user's request including `Cookie` |
| Subdomain takeover on a cookie-scoped or OAuth-allowlisted host | set/read session cookies or receive OAuth codes |
| IDOR on user update | change V's email/phone by id |
| Client-side path traversal in a SPA fetch | redirect the app's own authenticated request to the email-change or link-account endpoint: one click, CSRF tokens included (see `client_side_path_traversal`) |
| A `postMessage` sender, third-party script or same-origin page that exposes `location` on an OAuth landing page | break the flow (bad `state`, switched `response_type`/`response_mode`) so the code stays in the URL, and collect it through that gadget ("dirty dancing", `protocols/oauth`) |

## Real-world patterns

Search the disclosed-report library before you work a flow:
`search_disclosed_reports(query="password reset host header", vuln_class="account_takeover")`,
then `get_disclosed_report(id)` for the full steps. Representative public reports:

- GitLab #2293343 — reset email sent to an attacker-controlled secondary address via array email param (`user[email][]=V&user[email][]=A`), zero interaction.
- Remitly #2831902 — 0-click ATO through the password-reset start API.
- Uber #143717 — passwordless-signup endpoint changed any user's password.
- Shopify #867513, #796956 — account linking/email-confirmation bypass leading to takeover of existing and SSO accounts.
- Flickr #1342088 — direct AWS Cognito API calls changed the email attribute, bypassing the app's checks.
- Slack #737140 — request smuggling used to steal session cookies at scale.

For payload variants per flow: `search_payload_reference(query="password reset", topic="account_takeover")`.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_disclosed_reports` for the full write-ups):

- **SSO identity collisions.** Registering an SSO configuration whose identifier (entity ID, domain) collides with another organisation's locks them out or routes their users into yours.
- **Token theft through chains.** SSO login tokens and OAuth codes leaked by chaining an open redirect, a permissive `redirect_uri`, or a mobile deep link that loads an attacker URL with the bearer token.
- **Unverified email into OAuth.** Bypassing email verification before an OAuth grant gives third-party apps a "verified" email you do not own: takeover in every app that merges accounts by email.
- **Session lifecycle.** Sessions that survive logout, password change, disconnecting an external login, or "revoke session" (especially GraphQL/API tokens).
- **Preview and share links.** Preview or share links that bypass password protection or upgrade read-only shares to write.

## Proof standard

- Show the full chain on **your own two accounts**: A's action → V's credential/session obtained → logged in as V (screenshot of V's profile/email in A's browser, or `/api/me` returning V's id with A's newly obtained credential).
- Capture the delivery proof for token leaks: the email V received with the poisoned link, the log line on your listener (`interactsh`/your server) showing V's token, the response body containing the token.
- State the interaction required: none, victim opens an email link, victim visits a page. This decides severity (see `analysis/severity_calibration`).
- For pre-account takeover, show both sign-up paths and the final login with A's password into the merged account.
- Use `evidence_steps` in the report so the chain is re-run at filing: one step per hop with an `expect` on the field that proves it (V's email/id in the response).

## Anti-patterns

- Reporting "no rate limit on reset" or "token doesn't expire" alone. Triage closes these as informative unless you show takeover.
- Host-header poisoning where the link still points at the real host, or where the poisoned value only appears in a header the mail template ignores. Read the actual email.
- Token-in-Referer where no third-party resource loads on the token page.
- "Email change without password" with no way for an attacker to trigger it on the victim.
- Testing on accounts you don't own, or requesting resets for real users' addresses — never.
- Brute-forcing OTPs at volume against production without program permission; prove the missing limit with a bounded sample (e.g., 50 attempts, last one correct).
- Calling it ATO when you only reached a low-privilege session for a different flow; name what you actually obtained.

## Tells from disclosed reports
- **Reset and recovery flows dominate:** reset without interaction ($35k), a leaked reset token ($10k), a token leaking in a security-challenge flow ($15.3k), recovery auth bypass ($12k), a 0-click reset orchestrator (Remitly 2025). Walk each step with two accounts and carry ids and tokens across.
- **Every path that binds an email:** email change without verification (Reddit $5k), a race on verify plus change (Shopify $15k), invites without verification (Shopify Partners 2025), SCIM provisioning onto existing users (HackerOne 2025), `provisionuser` (Insightly).
- **Social login:** tokens from another app accepted (Reverb), Cognito attributes changed directly (Flickr), Apple sign-in code theft via response-type switch plus postMessage (Reddit).
- **Host header in reset or OAuth links** (Periscope ATO).
- **Weak framework secrets** (Flask/Redash session forgery), or `bot_key` `1-` matching any user.
- **Sessions that outlive logout, password change or provider disconnect** pay little alone. Mention them as impact amplifiers.

## Email-address parser discrepancies (modern ATO vector)
The identity check, the mail library and the SSO provider often parse one address three different ways. Aim for an address the *check* accepts as `@victim-org.com` while the mail goes to you, then use it wherever an email binds identity or org membership: signup with domain auto-join, invite accept, SSO just-in-time provisioning, email change, "verify your work email".
- Encoded words: `=?utf-8?q?attacker=40evil.com?=@victim-org.com`, `=?x?q?attacker=40evil.com=3e=00?=@victim-org.com`, with base64 variants `=?utf-8?b?…?=`.
- Quoted local parts: `"attacker@evil.com"@victim-org.com`, `"victim-org.com"@evil.com`.
- Comments and routes: `attacker@evil.com(@victim-org.com)`, `@victim-org.com:attacker@evil.com`.
- Separators and nulls: `attacker@evil.com%00@victim-org.com`, `attacker@evil.com%0a@victim-org.com`, `attacker@evil.com,victim@victim-org.com`.
- Unicode and punycode domains, a trailing dot `victim-org.com.`, uppercase, and plus or dot variants that collide with an existing user.

Signals: the app shows one address and mail arrives at another; an org auto-join or "verified domain" badge granted to your address; duplicate accounts for what should be one identity.
