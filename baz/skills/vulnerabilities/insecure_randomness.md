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
