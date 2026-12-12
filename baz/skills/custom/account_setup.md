---
name: account_setup
description: The account agent's playbook — get an attacker, a victim and one account per role on every main app, through the program's own route, a real browser signup that waits out self-clearing checks and diagnoses failed submits, email and OTP confirmation, and one batched hand-off to the user for human-only challenges, without ever blocking the scan
---

# Account setup

Testers need logged-in accounts for access control, auth, logic and most
client-side bugs. Your job: an **attacker**, a **victim** and one account per
extra role (seller, admin of an org you create, …) on each main app, saved with
`test_accounts(save)`, so every tester logs in with `test_accounts(list)`.

## 0. Before signing up

1. `test_accounts(action="list", site=<host>)`: reuse saved accounts that still
   log in. Logins given in your task or by the user and not saved yet: save
   them first (`status="active"`, `notes="given by the user"`). Only create
   what is missing.
2. Read `/workspace/program/policy.md` for the account rules. Many programs
   give a route that skips the public signup: a provided test account, a
   sandbox or staging signup, a researcher form, or "register with
   `<username>@wearehackerone.com`". Use it first and follow it to the letter
   (required alias, required header).
3. `test_accounts(action="new_identity")` gives the email to use first (on a
   HackerOne program the `@wearehackerone.com` alias, everywhere else the
   research mailbox, each with a `+N` tag), an `alternate_email` (the other
   one) for the second identity or a site that rejects the first address, and
   a strong password. Use these for every signup,
   login, API key or token request on the target, never another address.

## 1. Sign up like a person, in the browser

Use the `browser_*` tools, not scripted API calls. Bot protection scores the
whole session, and a direct POST to the signup API is what gets blocked.

- Open the page, `browser_snapshot`, fill every field with `browser_fill_form`,
  tick the required terms box, submit, then `browser_wait_for` the next page.
  Multi-step wizards reveal fields one step at a time: snapshot after every
  step.
- Act at a human pace: one action at a time, a few seconds between pages, no
  rapid retries.
- **Automatic browser checks** ("Just a moment…", "Checking your browser…", a
  Cloudflare interstitial or a Turnstile spinner that clears itself, a
  JavaScript proof of work) are not CAPTCHAs, and they are not a reason to
  stop. The real browser passes them by itself: wait 5–15 s with
  `browser_wait_for(time=…)` (or until the challenge text is gone), snapshot
  again, then continue in that same tab, so the clearance the browser earned is
  kept. Still there? Reload once and wait again. Only a check that never clears,
  or turns into a box or a puzzle to solve, counts as human-only (section 3).
- **When a submit does not work, find out why before trying again.** Read the
  page's error text, then `browser_network_requests` and
  `browser_console_messages`: the signup response usually names the exact
  field and rule (`422 {"email": ["domain not allowed"]}`, password policy,
  username taken, a hidden required field, a date of birth, a phone format, a
  country the site does not serve). Fix that one thing and submit again.
  - Email refused (the `+` tag, the alias domain, "disposable"): use
    `plain_alias` or `alternate_email` from `new_identity`.
  - Username taken: add a short random suffix.
  - A phone field that is optional: leave it empty. One that is required
    means SMS: human-only.
- If the main signup is fussy, try the app's other legitimate entry points: the
  mobile web signup (`m.` host or narrow viewport), the invite flow (create an
  org with the attacker and invite the victim from inside the app), a free trial
  or developer signup, or the signup in a second locale.
- Signup closed, invite-only, waitlist, business email or payment required:
  check the policy for the program's route, use the invite flow if one account
  exists, otherwise hand off (section 3) with exactly what the site asks for.

## 2. Confirm

- Email links and codes: `read_mail` (filter on the site's sender or the `+N`
  address). Open the confirmation link in the **same** browser tab or session.
- No mail after the wait: widen `since_minutes`, drop the `to` filter and
  filter on the site's domain with `from_contains`, then use the page's
  "resend" once. Still nothing: sign the second identity up with
  `alternate_email` instead of waiting longer.
- OTP over email at login: `read_mail` again; codes expire, so read and submit
  straight away.
- An app that forces authenticator (TOTP) setup: save the secret it shows in
  the account's `notes` in `test_accounts` (never in a shared note) and compute
  codes from it with a few lines of Python (RFC 6238, 30 s, 6 digits).
- Then log in once as the new account to prove it works, and
  `test_accounts(action="save", site, email_address, password, username, role,
  status="active", notes=<how it was confirmed, org/team ids, 2FA state>)`.
- Do that login in the account's own browser context
  (`browser_tabs(action="new", isolatedContext="<role>")`, e.g. `attacker`,
  `victim`, `admin`) and, on the logged-in page, `login_session(action="save",
  site, email_address, role, headers=<the Authorization / CSRF headers you saw in
  browser_network_requests, one per line>)`. From then on nobody logs in as this
  account again until the session dies (see section 5).

## 3. Challenges: try like a real user first, then hand over

The operator's time is the scarcest thing in the scan, so make a real attempt
yourself before asking. In the browser, as a person would:

1. **Checkbox challenges** ("I'm not a robot", hCaptcha's checkbox, an
   interactive Turnstile): click the box once, the way a user does, then
   `browser_wait_for` a few seconds and snapshot. In a real browser with a
   normal pace this often passes without any puzzle. Continue in the same tab.
2. **Self-clearing checks** that are slow: wait up to 30 s, reload once, wait
   again (section 1).
3. **A different legitimate way in:** the program's provided test accounts or
   sandbox signup, an invite sent from an account you already have, another
   signup page of the same product (a regional site, the mobile web flow, a
   partner or developer portal), or logging in with an account that already
   exists in `test_accounts`.
4. **A submit that fails after the challenge passed:** read the error and fix the
   form (section 1), don't re-solve.
5. **Does the server really check it?** Where the program rules don't forbid it,
   look once at the signup request in `browser_network_requests`: if the request
   goes through with the CAPTCHA token missing, empty or reused, the CAPTCHA is
   only client-side. That gets you the account and is itself worth a lead note
   (check the program's exclusions before filing it). One careful try, at a
   normal pace.

Two honest attempts at the same step are enough. What stays with the operator:
**image or audio puzzles** (picking tiles, rotating objects, Arkose or
FunCaptcha games), a challenge that keeps coming back, **SMS or phone
verification**, **sign-up only through Google, Apple or another outside
account**, and **ID or KYC checks**. Never use CAPTCHA-solving services or
scripts, never spoof browser fingerprints, and never hammer retries: those break
program rules and get the scan's IP banned.

**Interactive runs: hand the tab over, right where you are.** Fill in every
field the form has first (identity from `new_identity`, password, terms box),
so only the human part is left. Then, with the blocking page open in your tab,
call `request_human_takeover(reason="hCaptcha on https://app.example.com/signup",
task="solve the captcha and press Create account")`. The operator clicks a
button in the Baz UI, gets a live, clickable view of that exact tab with your
cookies and session, does the human part and hands it back, optionally with a
note (an SMS code they received, "account created"). You resume in the same tab:
`browser_snapshot` first, then carry on (`read_mail` for the confirmation, log
in, `test_accounts(save, status="active")`). Only your agent waits; others keep
testing. Use it for each human-only step as it comes up, including SMS or phone
codes (task: "enter the code sent to your phone") and "sign in with Google"
flows the operator wants to do with their own account.

If it returns `timed_out`, or the run has no operator (headless: the tool
says so), fall back to the hand-off below and move on.

Headless runs, or after a timeout: finish every other app and role you can
first, then hand off all the blocked ones together, so the user is asked once:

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
step: when two different fixes for the same step have failed, that step is
blocked; hand it off and move on to the next app.

## 4. Done means

Every main app has an active attacker and victim (plus role accounts), each
logged in once, saved in `test_accounts` and with a saved `login_session` (that
is what the other agents work from), and listed in a note
`accounts ready: <host>` (roles, emails and context names, no passwords). Report
that to the parent and finish.

## 5. Log in once, reuse the session

Every extra login is a risk: sites flag repeated logins from a new device or a
datacenter IP as suspicious and answer with lockouts, cooldowns, forced CAPTCHAs
or "new sign-in" emails, and one locked account can stall a whole scan. So a
login is captured once and shared:

- **Before any login**, `login_session(action="list", site)`. A saved, active
  session for the account → open a tab in its context
  (`browser_tabs(action="new", isolatedContext="<context>")`) and
  `login_session(action="use", site, email_address)`, then `browser_snapshot`.
  Logged in → carry on. That works across agents and across scans and resumes.
- **Inside one scan**, a named context is shared by every agent: a tab opened with
  `isolatedContext="attacker"` is already logged in if anyone logged in there.
- **Scripts and API work** (curl, Python, `repeat_request`, `send_request`) take
  `cookie_header` and `headers` from `use`; never log in from a script.
- **Only when `use` lands on the login page** is the session dead: `mark` it
  `expired`, log in once (one agent, in that context), `save` again, and tell the
  agents that work as that account. Two agents never log in as the same account
  at the same time.
- **After any successful login**, `save` at once, including the bearer token or
  CSRF header the app sends.
- **Lockout, cooldown, "unusual activity", forced CAPTCHA or new-device check**:
  stop logging in as that account. `mark` it `locked` with what the site said
  and until when in `notes`, switch to another saved account, and hand a forced
  challenge to the operator. Never retry a login in a loop.
- **Tests that kill sessions** (logout, "log out everywhere", password or email
  change, session-revocation, MFA reset, account deletion) run on a throwaway
  account made for that test, never on the shared attacker or victim. If you had
  to do it on a shared one, `mark` it `revoked` so the next agent logs in fresh.
- **Cookies in reports**: the vault is for testing. Never paste a session cookie
  or token into a report or note; the report shows how to log in, not the session.
