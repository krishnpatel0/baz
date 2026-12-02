---
name: cryptographic_failures
description: Web-facing cryptography that breaks — guessable signing secrets, signatures that do not cover what matters, hash length extension, CBC padding oracles, reused nonces and reusable signatures — found from the outside and proved by forging a value the server accepts
---

# Cryptographic Failures

The paid reports are not about cipher suites. They are about tokens and
signatures an attacker can **forge**: a session cookie signed with `N/A`, a
redirect signature that is `md5(secret + url)`, an API HMAC that signs the
nonce but not the endpoint or body, encrypted blobs with no integrity check.
The proof is always the same: produce a value the server accepts that you
should not have been able to produce.

## Attack surface

| Artefact | Look for |
|---|---|
| Signed session cookies (Flask `session`, Django `sessionid` signed cookies, Express `cookie-session`, Rails `_session`, Laravel) | weak or default secret → forge any user |
| JWTs (HS256) | weak secret, `alg` confusion (see `authentication_jwt`) |
| Signed URLs (redirects, downloads, image proxies, unsubscribe links) | `hash(secret + data)` → length extension; signature not bound to all parameters; duplicate parameters |
| API request signing (HMAC headers) | which parts are signed: method? path? body? query order? timestamp? |
| Encrypted tokens/blobs in parameters or cookies | CBC without MAC → padding oracle; ECB → block shuffling; static IV |
| Reset, invite, unsubscribe tokens | predictable or reused (see `insecure_randomness`) |
| Webhook signatures | verification optional, timing-unsafe compare, signature over the wrong bytes |

## Detection — probe and signal

| Probe | Vulnerable signal |
|---|---|
| Crack signed cookies/JWTs offline against common and default secrets (`flask-unsign --unsign --wordlist`, `hashcat -m 16500` for JWT, framework default keys) | secret recovered → re-sign a cookie as another user and the server accepts it |
| Change one parameter not obviously covered by a signature (path, method, body, duplicate param, parameter order) | request still accepted → the signature does not bind it |
| For `h(secret‖msg)` style signatures: length-extension tool (`hash_extender`, `hashpump`) appending `&url=...` | extended message + forged hash accepted |
| Flip bytes in the last block of an encrypted parameter | distinct errors for padding vs. content (padding oracle) |
| Swap or repeat 16-byte blocks of an encrypted token | structured change in the decrypted result (ECB) |
| Replay a signed request or signature on different content | accepted: no nonce/timestamp binding |
| Two tokens issued close together | shared prefixes, timestamps, counters |

Crack offline only, against values you obtained legitimately; never brute-force a live endpoint.

## Proof standard

- The forged artefact and the server accepting it: a cookie signed with the
  recovered secret logging you in as your *second* test account, an extended
  URL passing validation, a modified signed request executing.
- How the secret was obtained (wordlist hit, default value) without publishing
  it in full when it is a production secret.
- For padding oracles: decrypt or forge one value you own; do not run a full
  key recovery against production.

## Anti-patterns

- "Uses SHA-1/MD5" or "TLS 1.0 enabled" with no forgery — informational.
- Reporting a JWT's readable payload as a leak (it is only encoded).
- Running online brute force against a signing endpoint.
- Cracking a secret and then using it on other users' accounts.
