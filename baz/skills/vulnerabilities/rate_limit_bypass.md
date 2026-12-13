---
name: rate_limit_bypass
description: Missing or bypassable throttling on the endpoints where guessing pays — OTP and verification codes, reset tokens, login, room/share passwords, promo codes, single-use offers — and the bypasses (header spoofing, endpoint variants, GraphQL batching, races), proved on your own account
---

# Rate-Limit and Brute-Force Bypass

"No rate limit" alone rarely pays. It pays on the **one endpoint where a guess
becomes access**: a 4–6 digit OTP, a password-reset token check, a share or
room password, a promo or gift code, an email-verification code. The disclosed
pattern repeats: the flow is throttled everywhere except the step that
actually matters, or the throttle keys on something the attacker controls.

## Attack surface

| Endpoint | Guess space |
|---|---|
| OTP / 2FA / phone and email verification | 10^4–10^6 |
| Password reset token check (not the request step) | short or numeric tokens |
| Login and API token creation (REST *and* GraphQL mutations) | passwords of your own test account |
| Share links, room/broadcast passwords, invite codes | short secrets |
| Coupons, gift cards, promo codes, referral codes | structured codes |
| Single-use actions (redeem, accept offer, vote, retest payout) | parallel requests (see `race_conditions`) |

## Detection — probe and signal

| Probe | Vulnerable signal |
|---|---|
| 30–50 wrong attempts against **your own** account at a slow pace | no lockout, no CAPTCHA, no 429, same response time |
| Throttled? add `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `Forwarded` with changing values | counter resets per spoofed IP |
| Vary the identifier: case (`User@x`), trailing space/dot, `+tag`, URL-encoding, `%00` | each variant gets a fresh counter |
| Alternate endpoints: `/api/v1` vs `/v2`, mobile API, GraphQL mutation, legacy path, different HTTP method | one of them is not throttled |
| GraphQL aliases or array batching: 100 guesses in one request | one request, many attempts, counted once |
| Parallel requests at the moment of the check | more attempts accepted than the limit, or a single-use code redeemed twice |
| Response diff on the correct value | length/status difference confirms a hit without logging in |
| Code accepted after a new code was issued, or `0000`/empty code accepted | invalidation or validation missing |

## Measure it without load

A small, slow sample is the whole test. Against your own account, with the
correct code known to you:

```python
#!/usr/bin/env python3
# rate_probe.py URL FIELD WRONG_START COUNT CORRECT  (your own account only)
import sys, time, requests
url, field, start, count, correct = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
s = requests.Session()  # log in first and set cookies/headers here
codes = []
for i in range(count):
    r = s.post(url, json={field: f"{start + i:06d}"}, timeout=10)
    codes.append(r.status_code)
    if r.status_code == 429 or "too many" in r.text.lower():
        print(f"throttled after {i + 1} attempts"); break
    time.sleep(0.5)
print("statuses:", sorted(set(codes)), "attempts:", len(codes))
r = s.post(url, json={field: correct}, timeout=10)
print("correct code after the wrong ones:", r.status_code, len(r.text))
```

If 30–50 wrong attempts pass and the correct one still works, compute the
attack: `guess_space / observed_rate` (a 6-digit code at 10 requests/second
falls in about 28 hours on average across parallel sessions, less with
batching). State that number in the report instead of sending it.

GraphQL batching, one request carrying many guesses:

```bash
python3 - <<'E' > batch.json
import json; print(json.dumps([{"query": "mutation($c:String!){verifyOtp(code:$c){ok}}", "variables": {"c": f"{i:06d}"}} for i in range(100)]))
E
curl -sk https://H/graphql -H 'Content-Type: application/json' -H "Cookie: $C" --data @batch.json | head -c 400
# aliases, when arrays are refused:  {a1: verifyOtp(code:"000001"){ok} a2: verifyOtp(code:"000002"){ok} ...}
```

## Real-world patterns

- 2FA and email-verification codes with no attempt limit on the verify step
  (the send step was throttled): account takeover when combined with a known
  password or a pre-auth session.
- Reset-token check throttled by IP only, bypassed with `X-Forwarded-For`.
- GraphQL login or OTP mutation reachable through batching while the REST
  endpoint was limited.
- `search_disclosed_reports(query="rate limit otp")`, `query="2fa bypass brute"`,
  `query="graphql batching brute force"`.

## Proof standard

- Run against **your own** account or resource with a known correct value:
  show N wrong attempts accepted without throttling, then the correct value
  succeeding — and compute the full guess space against the observed rate.
- For bypasses, show the throttle engaging normally, then not engaging with the bypass.
- For single-use races, show the duplicated effect on your own account.

## Anti-patterns

- Brute-forcing real users' passwords or codes.
- Sending thousands of requests to "prove" it — the math plus a short sample proves it.
- Reporting missing limits on non-sensitive endpoints (search, contact forms).
- Calling an IP-based throttle a vulnerability without showing it can be bypassed or matters.

## Tells from disclosed reports
- **Whitespace and case in the identifier reset the counter.** A trailing space on the email in Shopify's Storefront `customerAccessTokenCreate` ($3.5k #1363672), appended spaces or `\n` in Khan Academy (#1040471). The bypass of an earlier fix is a recurring pattern, so retry variants after a patch.
- **Throttle message shown, but the correct password still logs in.** Reddit/Dubsmash (#1065186) and Shopify Storefront (#708013) returned 429 yet accepted the right credentials. Send the known-good one after tripping the limit.
- **Limit keyed on IP only.** IPv6 rotation inside a /64 or /128 (H1 #127844, Nextcloud #1154003), `X-Forwarded-For` for both captcha and lockout (Rockstar #210417, Nextcloud `trusted_proxies` #2230915), IP-only login limits (mopub #819930). Show the counter resetting with a header on your own account.
- **Same secret, second code path.** Nextcloud's reset flow was protected except the token-check endpoint (#1987062); WebDAV Basic auth (#1879549) and a password passed as GET on the share front page (#2094473) were uncounted; a `user_oidc` app lacked brute protection (#1954711). Try Basic auth, app-password, share-link, and legacy routes for the same secret.
- **Mobile API or provider API instead of web.** Tumblr's OAuth API allowed about 5000 login tries (#708917); Cognito direct calls skipped the app's signup limit (#947349); mobile 2FA `pin` was not limited (Slack #165727).
- **Lockout counted per account, not per password.** Rotate usernames for one password (spray) when per-email counters exist (Khan #1040471); per-minute windows that allow two or three tries each minute still fall to a slow loop (Semmle LGTM #504362); an unthrottled "resend" resets the attempt counter (Grab #205000, pixiv #703972 where the final step re-sent the code).
- **CAPTCHA drop.** Removing `g-recaptcha-response` entirely was accepted (#124173); resend-verification endpoints gave username enumeration past the captcha (#209008).
- **Reset-token guessing.** Valid tokens can be told apart by status (200 vs 302) or length, so a short or numeric token is brute-forceable (H1 #17512, Instacart #271533, Bohemia #332632 3-step helpdesk, Uber `/confirm` joining business accounts #281344). Prove with your own token plus the counted rate.
- **Brute-forcing a secret used by something else.** Share-link and room passwords (Nextcloud #1894653, Chaturbate $500 #385381), self-unlock codes (Valve $900 #410221), PIN logins whose token never expires (Affirm #766578), stats API tokens (Chaturbate #412526), promo-code brute with a metadata leak (Uber $3k #125707), password-confirm modals with a session already hijacked (Twitter #970157).
- **Low or none in triage.** Unthrottled email or SMS sending, reset-request spam, contact-us floods, long-password DoS, lockout DoS on a username (Lichess #3160210), and "no rate limit" with no reachable outcome were closed informative or paid nothing (#280389, #1166069, #1206004, Nextcloud #952349).
