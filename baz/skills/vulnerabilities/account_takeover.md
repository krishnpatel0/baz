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
- **Two auth stacks, one check.** Bugzilla's newer `/rest/*` routes accepted a disabled account's API key while the legacy API refused it ($4k). Hey kept accepting uploads from a closed account. Disable, close or downgrade an account, then replay its saved requests against every API family (v1/v2, mobile, GraphQL, `/internal`).
- **The rate limit sits on one step only.** pixiv limited the code-check step but not the final reset step, which also took the code. Brute-force the step that *consumes* the code, not the one that displays the form.
- **MFA mode switch.** Grammarly's login body carried `"mode"`; changing it to the email mode on a trusted device skipped the phone code. Flip every enum in the MFA request (`mode`, `method`, `type`, `channel`) and drop the code field.
- **Pre-account takeover.** Register the victim's (not yet registered) email, tick "trust this device", then change email or let them sign up: the trusted session survives (Drugs.com 2FA bypass, Shopify Collabs ATO).
- **Tokens leaking out of the flow:** reset tokens sent to analytics in page events with the full URL (HackerOne → Segment), a token in a delete-invitation request that could be replayed (TaxJar mass ATO), a token in an exported deep link (`proceed_to=`, Basecamp $6.3k), an exported Android `DeepLinkRouter` forwarding the access token. Check every third-party request the reset page makes.
- **OAuth `state` that carries the return URL** instead of a CSRF nonce: poison it to a path with an open redirect and the token leaves (Uber central). Logout endpoints that redirect on `Referer` make the next hop (Uber FB token chain).
- **Origin checks done by Referer or hand-split query strings.** `<meta name="referrer" content="never">` removed the Referer the Digits bridge trusted; `split("&")` ignored `;`, so `https://www.periscope.tv;@attacker.com` became attacker-controlled.
- **Default or empty signing keys.** Artifactory's empty join key gives a predictable HMAC key, so the join JWT can be forged (full admin, 2025). Redash and Flask instances with the default `SECRET_KEY` let `itsdangerous` mint a reset link for user 1. Try framework defaults before anything else when you see their cookie format.
- **Share and preview links that skip the gate.** Shopify theme previews could be generated without auth and ignored the storefront password ($3k).
- **Token not bound to the account it resets.** Take your own valid token and swap the identifier in the final submit: email in the body (Starbucks #315879), account number in the URL (TaxJar #1685970, mass ATO, the server looked up the account by URL instead of by token owner), or drop the token entirely (Legal Robot #265775). A verify-email link reused as a reset by removing `step=account` (binary.com #98469) shows tokens whose purpose is not bound either.
- **Mass-assignment on an "other fields" form.** Adding `email=attacker` to an accountant/team-access POST at `/accounts/<number>` rewrote the owner's email (TaxJar #1685970); profile/name endpoints that also accept `email` (Acronis #906790, Revive #3398283, Yelp #3766455 locked UI field) and an `EditUserProfile` POST where changing the user id then restoring it left your password on the victim (DoD #1627961). Send `email`, `phone`, `username`, `user_id` to every profile-update endpoint.
- **Email change that keeps the session or 2FA state.** Change A's email to an unregistered victim address, victim later registers or resets, and A's still-valid or "trusted device" session lands in V's account (DoD #3324823, Drugs.com #2885636, Rocket.Chat #1701378 where the confirmation link logs in past 2FA). Also: confirmation of the new address mailed to the old one after "change email before confirming signup" (Shopify #791775, 1.9k upvotes); API tokens surviving an unverified email change (Cloudflare #1812705). Cheap checks: does the confirm link log you in, and does the old session/trusted device survive.
- **Parallel requests sharing one OTP or token.** Two simultaneous email-change (or forgot-password) requests got the same OTP, so the code sent to your mailbox verified the victim address (Malwarebytes #3020733); a single-packet forgot-password burst produced time-derived tokens that collided with the victim's (Mars #2142109). Fire the requests in one packet and compare tokens.
- **Reset tokens that leak through third parties on the reset page.** Analytics/RUM events carrying the full URL (HackerOne Code to Segment #4000185 $200 and Datadog `view.url` #4071670 $200), CSP report endpoints (Snapchat #1626281), `http://` click-tracking links such as Mandrill (Automattic #206650), and a third-party-controlled Host header (Shopify #1092831). Open the link with devtools network tab and read every outbound request's URL, body and Referer.
- **Reset links that outlive changes.** Old tokens still valid after a new request, after email change (Nextcloud #145896, Imgur #685007, HackerOne #17383, same bug in ~8 programs), after login or after use (WakaTime #244642). The link itself logs you in without choosing a password (Weblate #223637, Legal Robot #164648), so a leaked link is a full session. Mostly $0 alone; report only with a leak path.
- **Reset by username/phone alone or by oracle.** Uber #143717 passwordless-signup `CREATE_NEW_PASSWORD` state with only a phone number ($10k class); a DoD `ForgotPasswordChangeRequest` JSON with `Username` + new `Password` and no token (#566811); TikTok #2443228 account recovery changed any account given the username ($12k) via parameter handling on an Android-only endpoint. Replay the final reset call alone with a different identity and drop each field.
- **Reset code brute force and its bypasses.** Nextcloud #1987062 ($500) token endpoint was the one lost-password route without throttling; resend resets the attempt counter (Grab #205000, same 3 guesses per cycle); rate limit keyed on spoofable `X-Forwarded-For` (Moneybird #723974); 4-digit SMS or PIN codes with no expiry (Grab #202425, Affirm #766578); the code accepted `0000` on phone change (inDrive #2588329 $2k); OTP verified on the client (Bumble #743545). Prove with a bounded sample.
- **Response manipulation of the verify step.** `{"status":false}` to `true`, or flipping the HTTP code, in the OTP/login response lets the client proceed when the server never re-checks (UPchieve #1406471, MTN #1709881 and #2762462, UPS #1490470, Mars #3228888). Only count it when the next authenticated API call also succeeds; most such reports pay $0 because the session is still unauthenticated.
- **Query-string parameter beats the body.** `change_password` took `?new_password=` over the POST body, enabling a GET-driven or CSRF change (Snapchat #96636 $1.5k). Duplicate keys, `user[email]` vs `email`, and JSON vs form variants are worth one try each.
- **OAuth/SSO identity handling.** Token minted for another `client_id` accepted (Picsart #739321); redirect_uri path traversal onto a page that leaks the code (pixiv #1861974 $2k, `callback/../../../ja/items/<attacker-owned>`); IDN lookalike redirect_uri (Semrush #861940); `;` vs `&` parser differences (Digits #126522), regex `.` in origin checks (`www.d.gits.co`, Digits #129873); duplicate `trusted` param silently marked the app trusted and skipped consent (GitLab #1148364 $5.6k); an SSO `entityId` with a trailing space beating the real one (Grammarly #976603 $10.5k); callback locking checked only by scheme, so a path-traversal open redirect leaked the Twitter token (Periscope #110293); a claimed Google Workspace trial gave a OneTap ID token for the victim's email (Priceline #671406).
- **Signup that skips verification a sibling flow enforces.** Stripe Connect OAuth signup (#1121896), legacy-to-new platform migration (Shopify Collabs #1679734 $800), sign-up with an existing unverified email logs you in (Liberapay #361194), re-registering the same unconfirmed email overwrites the account (MapLogin #64626), inviting an existing user exposes the confirm link to the inviter (CrowdSignal #915110), a hidden `/Account/Register` route (Essity #4071064). Try every registration entry point (web, mobile, partner, OAuth) with the victim's email.
- **Login-as and token-in-URL leaks.** GET `?signin=<user>` logged in as that user (DoD #2334420); autologin links that survive email/password change (Chaturbate #472026); live `confirm_device`/session-in-URL links indexed by search engines (Sorare #1817214 $300, DoD #1150573).
- **Truncation and normalisation.** Phone numbers cut to 10 digits send the OTP to another number (Uber #177551); DB column truncation (`VARCHAR(64/128)`, 4-byte unicode) makes `attacker@evil.com` + padding + `@allowed.com` pass an email-domain allowlist (Phabricator #2224 $1k, #2233 $500, Concrete CMS #4795); reset key set to a space matched (LINE #968742); `uniqid()` tokens (Revive #576504); Mongo `$regex` object as the token (flintcms #386807).
- **Session context not bound.** Cookie from a low-privilege console valid on the admin XML-RPC API (#3672641); the same session cookie issued to different accounts after re-login (Federalist #250688); client-side "confirm password" whose success response can be replayed (Khan #1040373); session fixation by cookie tossing from a sibling subdomain (Shopify #423136); a share-password page that does not rotate the session (Nextcloud #1181962).
- **Mail security scanners click verification links for you.** Link-scanning bots visited the verification URL, so an address you could not read mail for still got verified, giving SSO or org-domain access (HackerOne #2798380, $2500). Try verification flows on corporate addresses you can make the scanner reach, and prove it with your own account.
- **Old email-change and invite links keep working.** A pending email-change link stayed valid after a later email change (Mattermost #1114347), and a Discourse invite key logged in without checking the email (#242765, $1024). Replay confirmation links after a second change and consume invite keys from another browser.
- **2FA lockout through a pre-account.** Sign up with the victim's address, enable 2FA before verifying, and the real owner is locked out even after a reset (Omise #699200; Cloudflare #1618021 on unverified accounts). Check whether 2FA can be enabled before the email is verified.
- **Device-code style login flows.** Nextcloud's login flow v2 let an attacker start the flow and send the victim the approval URL labelled with a trusted app name, then collect an app password (#1169033). Look for "log in on another device" flows where the victim authorises a session you hold.
- **Login CSRF through OAuth.** Dropping the final redirect of an OAuth login and handing the callback URL to the victim signed them into the attacker's account (Mixmax #233379). Check that `state` is bound to the browser that started the flow.
- **A trailing CRLF dodges SSO enforcement.** Registering `victim@corp.com%0d%0a` skipped the SAML domain enforcement while still matching the domain (HackerOne #2101076). Append `%0d%0a`, `%00` and spaces to emails wherever a domain rule decides who must use SSO.
- **Username and handle spoofing.** A `%0a` appended to a username created a lookalike of an existing account (Phabricator #3921), U+180E (Mongolian vowel separator) passed an invisible-character filter (Twitter #785243), and reserved brand handles were registrable (HackerOne #97377). Test uniqueness checks with control and invisible characters.
- **Lockout abuse.** Scripted wrong-password attempts locked arbitrary accounts (Reddit #1582778). It is a lower-severity side effect of lockout design; mention it only if no better impact exists.
- **What triage did with the noise.** About 40 of 66 tagged reports were "session not expired after logout/password change" or "no rate limit on reset email" and were closed at $0 or informative. Money came from: no-interaction resets, token leaks, OAuth code theft chains, and pre-account/verification gaps.

## Email-address parser discrepancies (modern ATO vector)
The identity check, the mail library and the SSO provider often parse one address three different ways. Aim for an address the *check* accepts as `@victim-org.com` while the mail goes to you, then use it wherever an email binds identity or org membership: signup with domain auto-join, invite accept, SSO just-in-time provisioning, email change, "verify your work email".
- Encoded words: `=?utf-8?q?attacker=40evil.com?=@victim-org.com`, `=?x?q?attacker=40evil.com=3e=00?=@victim-org.com`, with base64 variants `=?utf-8?b?…?=`.
- Quoted local parts: `"attacker@evil.com"@victim-org.com`, `"victim-org.com"@evil.com`.
- Comments and routes: `attacker@evil.com(@victim-org.com)`, `@victim-org.com:attacker@evil.com`.
- Separators and nulls: `attacker@evil.com%00@victim-org.com`, `attacker@evil.com%0a@victim-org.com`, `attacker@evil.com,victim@victim-org.com`.
- Unicode and punycode domains, a trailing dot `victim-org.com.`, uppercase, and plus or dot variants that collide with an existing user.

Signals: the app shows one address and mail arrives at another; an org auto-join or "verified domain" badge granted to your address; duplicate accounts for what should be one identity.
