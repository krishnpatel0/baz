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
