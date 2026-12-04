---
name: saml
description: SAML SSO attacks — signature stripping and wrapping (XSW), comment/canonicalization tricks, assertion replay and audience confusion, XXE/XSLT in SAML parsing, RelayState and domain-enforcement flaws
---

# SAML SSO

SAML bugs are among the highest-paid authentication bugs because a forged or
mis-validated assertion logs you in as anyone. The Service Provider (SP) must
verify: signature over the *assertion it actually reads*, issuer, audience,
recipient/destination, `InResponseTo`, time window, and one-time use. Each
missing check is a bug.

## Attack surface

| Item | Where |
|---|---|
| ACS endpoint (receives `SAMLResponse`) | `/saml/acs`, `/saml/consume`, `/sso/saml`, `/users/saml/auth`, `/auth/saml/callback`, `/Shibboleth.sso/SAML2/POST` |
| SP metadata | `/saml/metadata`, `/saml2/metadata.xml` — tells you entity id, ACS URL, signing requirements, `WantAssertionsSigned` |
| SP-initiated login | `/saml/login?RelayState=...` — RelayState is often an open redirect |
| Org SSO configuration | admin pages that set IdP metadata/cert, domain enforcement, JIT provisioning |
| IdP side (if in scope) | login page, `SAMLRequest` handling (deflated + base64 in GET) |

Get a real, valid `SAMLResponse` for **your own** account first: configure a test
IdP if the product lets orgs bring their own (Okta dev, Auth0, Keycloak, or
`samltest`-style IdPs), or capture yours from the browser (`list_requests` filtered
on the ACS URL). Decode: URL-decode → base64-decode (POST binding is not deflated).

## Detection — probe and signal

Keep one untouched valid response as control. Change one thing per test.

| Probe | Vulnerable signal |
|---|---|
| Change `NameID` (or the email attribute) to the victim's, keep the signature | login as victim — signature not verified at all |
| Remove the `<ds:Signature>` element(s) entirely, change `NameID` | login — signature optional when absent |
| Sign with your own key (self-signed cert embedded in `KeyInfo`) | accepted — SP trusts the cert in the message instead of the configured one |
| XSW: keep the signed assertion, add a second unsigned assertion (or move the signed one into `Extensions`/`Object`) with victim `NameID`; try the 8 XSW layouts | login as victim — verifier checked one node, app read another |
| Comment truncation: `NameID` = `victim@target.com<!---->.attacker.com` for an account you registered as `victim@target.com.attacker.com` | logged in as `victim@target.com` — canonicalization drops the comment, text extraction reads the first text node |
| Replay the same valid response twice | second login succeeds — no one-time-use / `InResponseTo` check |
| Response issued for SP B (other tenant/app) sent to SP A | accepted — `Audience`/`Recipient`/`Destination` not checked; cross-tenant login |
| Response from **your** org's IdP asserting a user of **another** org (multi-tenant SPs) | logged into the other org — IdP not bound to tenant/domain (domain-enforcement bypass) |
| Expired assertion (`NotOnOrAfter` in the past) | accepted |
| `DOCTYPE` with external entity inside `SAMLResponse` | OOB DNS/HTTP callback (`interactsh`) — XXE in the SAML parser (see `xxe`) |
| XSLT `Transform` inside the signature's `Transforms` | callback — XSLT executed before signature validation |
| `RelayState=https://attacker.tld` | redirected after login (open redirect; higher if it leaks tokens) |
| Unsigned `LogoutRequest` / `LogoutResponse` | logout CSRF (low) |

Tools: SAML Raider (Burp) generates XSW variants and re-signs. In the sandbox,
decode and edit with Python (`base64`, `zlib`, `lxml` are available) and, for
re-signing with your own test key, `signxml` (already in `/app/.venv/bin/python`)
with a self-signed cert from `openssl req -x509 -newkey rsa:2048 -nodes`. A
response re-signed with your key being accepted means the SP trusts any
certificate embedded in `KeyInfo` — the bug to test first after XSW.
Payload variants: `search_payload_reference(query="xml signature wrapping", topic="saml")`.

## Real-world patterns

`search_disclosed_reports(query="saml", vuln_class="saml")` (also search `query="saml signature"` without a class — many are filed as authentication).

- GitHub #2579939 — SAML signature verification bypass allowed logging into other users.
- Uber #223014 — SAML authentication bypass on an internal chat host.
- HackerOne #2101076 — SAML signup domain-enforcement bypass gave access to another organization; #888930 — SAML response reuse.
- Rocket.Chat #3827674 — XML signature wrapping in SAML SSO.
- Informatica #106865 — XXE through the SAML endpoint.
- Samlify #356284 — library-level signature wrapping (check the SP's SAML library and version with `tech_detect` / `cve_queue`).

## Proof standard

- Two accounts you control (attacker and victim identities, ideally in two orgs/tenants for cross-tenant claims).
- Show the original assertion, the exact modification (diff of decoded XML), the ACS request, and the resulting session belonging to the victim (`/api/me` showing the victim's id/email).
- For XXE/XSLT, an OOB callback with the target's IP, not just an error.
- For replay, two logins from the same captured response with timestamps.
- Never assert as a real employee's or customer's identity; use an identity you registered or one the program provided.

## Anti-patterns

- Reporting "signature not required" because the response body has no signature, when the **assertion** inside is signed — check both levels.
- Calling a modified response "accepted" when the SP silently falls back to an existing session cookie. Use a fresh browser/cookie jar for every attempt.
- RelayState open redirect filed as critical with no token leak.
- Testing IdP-side brute force or creating orgs at scale; one test tenant is enough.
