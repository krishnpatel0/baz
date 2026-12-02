---
name: type_juggling
description: Loose-comparison and type-confusion bypasses — PHP == juggling and magic hashes, JSON type switching against JS/Ruby/Python checks, array/object injection into auth, token and signature comparisons
---

# Type Juggling and Type Confusion

When a security check compares values loosely, or trusts that a parameter is a
string, sending a different JSON/form type changes the result. Classic in PHP
(`==`, `in_array`, `strcmp`, `switch`), and common in Node (`==`, `.includes`,
object injection into ORM filters) and in any API that deserializes JSON into
untyped values.

## Attack surface

- Login, password reset, OTP/2FA verification, CSRF tokens, API-key/HMAC/signature checks, coupon/voucher codes, license keys, "is admin" flags, captcha answers.
- Any JSON API (types are attacker-chosen), and form APIs where `param[]=` or `param[key]=` becomes an array/hash (PHP, Rails, Express `qs`).

## Detection — probe and signal

Change only the **type** of one value; keep everything else identical to a
request you know fails. A different, successful result is the signal.

| Send instead of the string | Effect on a loose check | Look for |
|---|---|---|
| `true` (JSON) | PHP `true == "anything"` is true | login/token/OTP accepted |
| `0` (JSON number) | PHP < 8: `0 == "abc"` is true | accepted on PHP 7 targets |
| `null` / omit field | `null == ""`, `strcmp(null, ...)` warnings | check skipped |
| `[]` / `param[]=x` | `strcmp([], "secret")` returns NULL → `NULL == 0` is true; `md5([])` is NULL | accepted, or PHP warning in response revealing the code path |
| `{"$ne": null}` / `param[$ne]=x` | object injected into a Mongo/ORM filter | see `nosql_injection` / `orm_leak` |
| `"0e1"` style strings | PHP `"0e123" == "0e456"` (both floats 0) | hash comparisons with `==` |
| `["value"]` vs `"value"` in JS | `["a"] == "a"` is true; `arr.includes(x)` / `indexOf` behave differently on arrays | role/allowlist checks passed |
| Large numbers / floats / `1e3` / `"1"` vs `1` | integer overflow, `parseInt` truncation, string-number confusion in amount/quantity checks | price/limit bypass (see `business_logic`) |

### Magic hashes

If the app compares `md5($input) == $stored` (or sha1/crc32) with `==`, any input
whose hash is `0e` followed by digits equals any other such hash. Known inputs:

| Algorithm | Input | Hash starts |
|---|---|---|
| MD5 | `240610708` | `0e462097431906509019562988736854` |
| MD5 | `QNKCDZO` | `0e830400451993494058024219903391` |
| SHA1 | `10932435112` | `0e07766915004133176347055865026311692244` |

Useful when a stored hash (password, token, signature) is itself a magic hash, or
when the check is `hash(input) == "0"`. Fetch more: `search_payload_reference(query="magic hashes", topic="type_juggling")`.

Fingerprint the stack first (`tech_detect`): PHP version matters — PHP 8 changed
`0 == "abc"` to false, but `true`, arrays and `0e` strings still bite.

## Real-world patterns

`search_disclosed_reports(query="type juggling")`:

- ExpressionEngine #202774 — type juggling → PHP object injection → SQL injection chain.
- Phabricator #86022 — CSRF token validation bypassable through type juggling.

## Proof standard

- Two requests differing only in the value's type: the string version fails, the juggled version succeeds (logged in, token accepted, action performed). Include both responses.
- Show the resulting impact on your own account (session as the target user, action completed).
- If you inferred the comparison from an error/warning, quote it.

## Anti-patterns

- Claiming juggling from a 500 error alone. An error is a lead; success is the finding.
- Testing magic hashes against arbitrary login forms with no evidence of `==` hashing — it only works when a stored or expected hash is itself `0e\d+`.
- Forgetting to check whether the "success" response is followed by a real session (some apps return 200 with an error body).
