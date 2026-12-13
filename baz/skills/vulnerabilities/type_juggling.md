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

## Tells from disclosed reports

Classic PHP `==` juggling is rare in the library (3 reports); the same "attacker picks the type" idea shows up much more as object-in-place-of-string in Node/Mongo and Rails (see `orm_leak` and `nosql_injection`).

- **Loose hash/token comparison against a user-supplied string.** Phabricator's CSRF check was `$token == $valid` with `$valid` an HMAC-SHA1 hex string; whenever it came out as `0e<digits>` any token that parses as 0 (send `0`) matched, so some users' tokens were guessable in one try. Same file had `$valid != $signature` in Conduit login (#86022). Grep targets: `==`/`!=` on `sha1(`, `md5(`, `hash_hmac(`, `substr($digest...)`.
- **Cookie/token checks where only exploitation odds are low.** ImpressCMS autologin compared `md5(pass.salt.date) != $cookie_hash`; the PoC brute-forced the date field in the cookie (`autologin_pass=<date>:0`) until the server-side md5 was `0e...`, with the author admitting it could take very long (#1081986, low). You control a varying input (date, nonce) so you can search for a `0e` collision; say how many requests it needs.
- **Juggling as the first link of a chain.** A loose comparison let ExpressionEngine reach `unserialize()` on user data, then a PHP object chain to SQL injection (#202774, writeup by Foxglove Security). When you find a type-sensitive branch, ask which later code trusts the "validated" value.
- **Arrays where a string is expected.** `?user_input[]=x` into Rails `redirect_to(params[:x])` calls a controller method named `x_url`, so 500 vs redirect enumerates helper methods (Rails #1106652); `ctID[]=4` produced `where ctID = Array` and a SQL error with the full query (Concrete CMS #4811, info only). Rails JSON params `[nil]` or `{}` for a token slip past `nil?` checks and turn `find_by(token: params[:token])` into `IN (NULL)` or an empty WHERE (Rails CVE-2016-6317, #139321). Send `param[]`, `param[k]=v`, `null`, `[null]`, `{}` on any token/lookup parameter.
- **Typed value reaches a dynamic method call.** GitLab `IssuableFinder` called `public_send(state)` on the `state` param; `state=delete_all` wiped every issue on the instance (#186194). Don't try it live; `state=nonexistent` returning a 500 proves the sink.
- Most PHP-8 targets no longer treat `0 == "abc"` as true; the bugs that still work are `0e` strings, `true`, arrays and NULL returns from `strcmp()`/`md5()`.
