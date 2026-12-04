---
name: account_setup
description: The account agent's playbook — get an attacker, a victim and one account per role on every main app, through the program's own route, a real browser signup, email and OTP confirmation, and a fast hand-off to the user for human-only challenges, without ever blocking the scan
---

# Account setup

Testers need logged-in accounts for access control, auth, logic and most
client-side bugs. Your job: an **attacker**, a **victim** and one account per
extra role (seller, admin of an org you create, …) on each main app, saved with
`test_accounts(save)`, so every tester logs in with `test_accounts(list)`.

## 0. Before signing up

1. `test_accounts(action="list", site=<host>)`: reuse saved accounts that still
   log in. Only create what is missing.
2. Read `/workspace/program/policy.md` for the account rules. Many programs
   give a route that skips the public signup: a provided test account, a
   sandbox or staging signup, a researcher form, or "register with
   `<username>@wearehackerone.com`". Use it first and follow it to the letter
   (required alias, required header).
3. `test_accounts(action="new_identity")` gives the email (the research alias
   with a `+N` tag), an `alternate_email` on the other mailbox for sites that
   reject the alias or for the second identity, and a strong password.

## 1. Sign up like a person, in the browser

Use the `browser_*` tools, not scripted API calls. Bot protection scores the
whole session, and a direct POST to the signup API is what gets blocked.

- Open the page, `browser_snapshot`, fill every field with `browser_fill_form`,
  tick the required terms box, submit, then `browser_wait_for` the next page.
- Act at a human pace: one action at a time, a few seconds between pages, no
  rapid retries.
- **Automatic browser checks** ("Checking your browser…", a Cloudflare
  interstitial that clears itself, a JavaScript proof of work) are not
  CAPTCHAs. The real browser passes them by itself: wait 5–15 s with
  `browser_wait_for(time=…)`, snapshot again, then continue.
- If the form fails validation, read the message and fix that field: password
  rules, username taken, phone format, country.
- If the main signup is fussy, try the app's other legitimate entry points: the
  mobile web signup (`m.` host or narrow viewport), the invite flow (create an
  org with the attacker and invite the victim from inside the app), or the
  signup in a second locale.

## 2. Confirm

- Email links and codes: `read_mail` (filter on the site's sender or the `+N`
  address). Open the confirmation link in the **same** browser tab or session.
- OTP over email at login: `read_mail` again; codes expire, so read and submit
  straight away.
- Then log in once as the new account to prove it works, and
  `test_accounts(action="save", site, email_address, password, username, role,
  status="active", notes=<how it was confirmed, org/team ids, 2FA state>)`.

## 3. Human-only challenges: hand off fast, keep the scan moving

An **interactive CAPTCHA** (reCAPTCHA or hCaptcha image or checkbox, an
interactive Turnstile, Arkose or FunCaptcha, Kasada or PerimeterX blocks),
**SMS or phone verification**, or **ID or KYC checks** are for the user. Never
solve, script around, spoof fingerprints past, or hunt API side doors around
them. That breaks program rules and gets the IP banned.

The moment you hit one:

1. Prepare everything so it takes the user one minute: site URL, the exact
   email and password from `new_identity`, the username, and which role it is
   for.
2. Write it as a note (`create_note(title="accounts needed: <host>",
   category="plan", tags=["accounts", "<host>"])`, with no password in the note:
   say "password from test_accounts new_identity, saved as unverified") and
   `test_accounts(save, status="unverified")` so the credentials are stored.
3. Tell your parent in one message, then `wait_for_user` (interactive runs).
   Testers carry on with unauthenticated and pre-auth work meanwhile. In a
   headless run (no `wait_for_user` tool) nobody can answer: finish with the
   note and the unverified accounts listed, so the gap shows in the report.
4. When the user says it's done, `read_mail` for the confirmation, confirm,
   log in, and `save` with `status="active"`.

Never stop silently on a challenge, and never loop retrying the same blocked
step: three identical failures mean hand off.

## 4. Done means

Every main app has an active attacker and victim (plus role accounts), each
logged in at least once, saved, and listed in a note
`accounts ready: <host>` (roles and emails, no passwords). Report that to the
parent and finish.
