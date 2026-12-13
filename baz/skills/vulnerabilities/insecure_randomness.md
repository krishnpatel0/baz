---
name: insecure_randomness
description: Predictable tokens and identifiers — time-based and sequential IDs, UUIDv1, Math.random/mt_rand/random seeds, short codes, MongoDB ObjectIds, and proving prediction of another user's token
---

# Insecure Randomness / Predictable Tokens

A token is a secret only if it cannot be guessed. Reset tokens, invite links,
magic-login links, email-verification codes, share links, API keys, session ids,
coupon codes and "unguessable" object ids are all worth sampling. The finding is
that an attacker can **compute or enumerate another user's live token**.

## Attack surface

| Token | Where |
|---|---|
| Password-reset / magic-link / email-verify tokens | emails you receive for your own accounts |
| Invite / share / "anyone with the link" URLs | docs, files, calendars, payment links, reports |
| Object ids used as authorization | `/invoice/<id>`, `/download/<uuid>`, signed-URL ids |
| OTPs, voucher/gift codes, referral codes | SMS/email, checkout |
| Session ids, CSRF tokens, API keys | cookies, headers, settings pages |

## Detection — collect, then analyse

Generate **many** tokens for accounts you own, as close together in time as
possible, and record the server time (`Date` header) for each.

```bash
for i in $(seq 1 30); do
  curl -s -D - -o /dev/null -X POST https://target.com/api/password/reset \
       -H 'Content-Type: application/json' -d '{"email":"a+'$i'@yourdomain"}' | grep -i '^date'
done
# then collect the tokens from the mailbox
```

| Pattern in the sample | What it means | Next step |
|---|---|---|
| Incrementing integers / hex | sequential | request one for you right before/after the victim; neighbour values belong to others |
| Hex of length 24 starting with the same 8 chars (`64f1a2b3...`) | MongoDB ObjectId: 4-byte timestamp + 5-byte machine/process + 3-byte counter | predict ids created near a known time — counter increments by 1 |
| UUID with version nibble `1` (`xxxxxxxx-xxxx-1xxx-...`) | UUIDv1: timestamp + clock seq + MAC | sandwich attack: generate one before and one after the victim's, enumerate the timestamps in between (`guidtool`) |
| UUIDv4 (`-4xxx-` and variant `8/9/a/b`) | 122 random bits | not predictable — stop unless generated with a weak PRNG |
| Token = `md5/sha1(email|time|id)` | derive it: hash candidates of `email+timestamp` around the `Date` header and compare | compute the victim's token |
| Base64 that decodes to JSON/`user:time` | encoded, not random | forge for another user |
| Short numeric codes (4–6 digits) without lockout | brute-forceable | bounded brute-force proof (see `mfa_bypass`) |
| Values that repeat across restarts, or two accounts getting the same token | seeded PRNG / static seed | replay |
| JS-generated tokens (`Math.random()`, `Date.now()`) | V8 xorshift128+ is recoverable from ~5 consecutive outputs | recover state with a solver (e.g., `v8_rand_buster`-style z3 scripts) |
| PHP `mt_rand()` / `rand()` / `uniqid()` | `uniqid()` is the microsecond clock in hex; `mt_rand` seed recoverable (`php_mt_seed`) | predict next outputs |
| Python `random`, Java `java.util.Random` | Mersenne Twister needs 624 outputs; `java.util.Random` 2 outputs | predict |

Quick statistics: decode to bytes and look at entropy and per-position variation:

```python
import collections, math
toks = open("tokens.txt").read().split()
for i in range(len(toks[0])):
    c = collections.Counter(t[i] for t in toks if len(t) > i)
    print(i, len(c), round(-sum(n/len(toks)*math.log2(n/len(toks)) for n in c.values()), 2))
```

Positions that never change, or change like a clock, show the structure.

None of `guidtool`, `php_mt_seed`, `untwister` or `z3` is in the sandbox. The
UUIDv1 sandwich needs only the standard library:

```python
import uuid
a, b = uuid.UUID("<yours before>"), uuid.UUID("<yours after>")   # same clock_seq and node
assert a.version == b.version == 1 and a.node == b.node
for t in range(a.time + 1, b.time):          # 100 ns ticks between your two tokens
    cand = uuid.UUID(fields=(t & 0xffffffff, (t >> 32) & 0xffff, ((t >> 48) & 0x0fff) | 0x1000,
                             a.clock_seq_hi_variant, a.clock_seq_low, a.node))
    print(cand)                               # feed to the reset/share URL, stop at the first hit
```

Count `b.time - a.time` first: a 50 ms gap is 500,000 candidates, which is a
finding only if the endpoint has no rate limit and you prove it with a bounded
run. Narrow the gap by requesting your two tokens in the same burst as the
victim's request. For `mt_rand`/`Math.random` state recovery, describe the
weakness with the collected samples and the generator named in the source or
bundle; full seed cracking needs tools the sandbox does not have.

Source review (white-box): grep for `Math.random`, `mt_rand`, `rand(`, `uniqid`,
`random.random`, `new Random(`, `uuid1`, `time()` near token generation — see
`custom/source_aware_sast`. Reference: `search_payload_reference(query="uuid v1 sandwich", topic="crypto")`.

## Real-world patterns

`search_disclosed_reports(query="predictable token")` and `query="guessable uuid"`:
look for reports where reset or share tokens were derived from time or ids. Upserve
#249131 shows the related failure of client-chosen UUIDs.

## Proof standard

- Two accounts you own. Generate the victim's token through the normal flow (victim requests reset), then **compute or enumerate it from the attacker side without access to the victim's mailbox**, and use it (reset succeeds, share opens). Show the computation (script + inputs) and the success response.
- For ObjectId/UUIDv1 enumeration, show the number of candidates needed and that the valid one was found within it.
- State the guess budget and rate limits — a 2^40 search is not a finding.

## Anti-patterns

- "The token is only 32 hex characters" — length isn't predictability.
- UUIDv4 or `secrets`/`crypto.randomBytes`-based tokens labelled weak without evidence.
- Sequential ids where the server also checks ownership (that's not a vuln; it's an IDOR test — see `idor`).
- Enumerating real users' tokens on production. Prove on accounts you control and stop at the first success.

## Tells from disclosed reports

- **A single-packet reset race exposes time-derived tokens.** On X/Mars, forgot-password requests for the attacker and the victim sent together in one packet (Burp "send group in parallel", HTTP/2 single-packet) produced a reset token that worked for the victim's account. If the token comes from a timestamp or a time-seeded PRNG, two requests in the same tick get the same value. Prove it with two accounts you own: if both mails carry the same token, that is the finding (Mars, high ATO).
- **Hashing adds no entropy.** `md5(rand()-picked chars)` (concrete5 `genString`), `uniqid()`-based session ids (Revive Adserver) and `sha1(email.time())` all look random but only carry the entropy of what went in. When a token is 32/40 hex, work out what it hashes before calling it strong.
- **Low-entropy invite tokens on admin consoles.** GitHub Enterprise Server's Management Console invite tokens were short enough to brute-force a pending invite into an account. Measure alphabet^length against the request rate the endpoint allows, and say that the attack needs an invite to be pending (GitHub).
- **OAuth `state`/PKCE `code_verifier` from a weak PRNG in mobile apps.** Grammarly Keyboard for Android generated the PKCE verifier with a non-secure `Random`, so a co-installed app could guess it and redeem the auth code for the session cookie. Decompile the app and grep for `new Random(`, `Math.random`, `arc4random_uniform` misuse near `code_verifier`, `state` or `nonce`. `java.util.Random` falls to 2 outputs (Grammarly).
- **Secrets made in the browser.** Nextcloud's default share-link passwords came from `Math.random()` in `GeneratePassword.js`. crypto-js 3.1.x `WordArray.random` used only `Math.random()`. Rocket.Chat mobile's first E2EE password had a biased generator. Search bundles for password, key or IV generation and check the crypto-js version.
- **Predictable `Math.random()` multipart boundaries.** undici picked `multipart/form-data` boundaries with `Math.random()`. If the server also sends requests to a URL you control (webhooks) that leak consecutive outputs, you can predict the next boundary and put it in a field you control to inject or override form fields in the backend request. This is a chain, so show both halves.
- **Seed spaces that collapse.** Splatoon 3's anticheat used a 32-bit seed that its shuffle cut down to 1,024 secondary seeds, so every answer could be precomputed. Look for derived seeds that go through `% n`, a mask or a small table before use. The derived space is what counts, not the primary seed.
- **Token lifecycle bugs come with weak tokens.** Twitter reset links mailed to an old address still worked after the email changed. Every Coinbase device-confirmation token sent on reload stayed valid. Sorare confirmation links could be reused, and Google had indexed them (`site:target inurl:token`). Ask for several tokens, change the email or password, then try the old ones.
- **Time-seeded tokens collide under concurrency.** Beyond Mars, any token built from `time()`/`microtime`/`uniqid` plus little else can be replayed by firing a victim request and your own in the same millisecond. Ask for tokens in bursts of 10-30 parallel requests and diff them for shared prefixes.
- **Client-side `Math.random()` outputs can leak.** When a page or API echoes several consecutive random values (ids, nonces, boundaries), a V8 state solver predicts later ones. Collect them from your own session first (undici #2913312, Nextcloud #1745702).
- **Grep reports alone get N/A.** "Uses Python `random`" (Gratipay), "joola uses `Math.random()` for tokens" and a scanner flagging `new Random()` inside jsoup in a mobile app were all closed with no bounty. Show that the weak value is a security token an attacker can reach and predict or enumerate.
