---
name: hurl
description: Reproducible, reviewable HTTP request chains with captured values and an assertion at every step, for multi-step security proofs, vulnerable-versus-fixed regression cases and low-rate semantic oracles (Python requests.Session in the sandbox; the Hurl tool itself is not installed)
---

# HTTP Chains for Security Proofs

Use a scripted chain when a proof needs an ordered HTTP session whose
requests, captured values and assertions should be reviewed and replayed:
authentication flows, redirects, cookies, CSRF tokens, upload lifecycles,
patch regression, paired semantic-differential cases.

The Hurl tool (hurl.dev) is not available in this sandbox (its binaries need a
libxml2 this image does not ship), so write the chain as a short Python script
with `requests.Session`: same structure, same discipline. It sends exactly what
it says; it does not make state-changing requests safe. Review scope, methods,
targets and captured secrets before every run.

## Minimal chain

```python
#!/usr/bin/env python3
"""chain.py: one reviewed case, one authorized target. Usage: python3 chain.py BASE_URL"""
import re, sys
import requests

base = sys.argv[1].rstrip("/")
s = requests.Session()            # keeps cookies across the chain
s.headers["User-Agent"] = "baz-chain"
T = (5, 15)                       # connect, read timeouts

def step(name, cond, resp):
    print(f"{'PASS' if cond else 'FAIL'} {name}: {resp.status_code} {resp.url}")
    if not cond:
        sys.exit(1)               # stop at the first broken assumption

r = s.get(f"{base}/session", timeout=T, allow_redirects=False)
step("session page", r.status_code == 200 and r.headers.get("Content-Type", "").startswith("text/html"), r)
csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)          # capture

r = s.post(f"{base}/action", data={"csrf": csrf, "operation": "noop"}, timeout=T, allow_redirects=False)
step("action accepted", r.status_code == 204, r)
```

Run it against one authorized target first: `python3 chain.py https://lab.example`.
Traffic goes through the sandbox proxy, so every request is captured for
evidence. Pass credentials from `test_accounts` as arguments or environment
variables, never hard-coded, and do not print headers or bodies that contain
them.

For a two-step check `curl` is enough: `curl -sk -c jar -b jar ...` keeps
cookies between calls; `--path-as-is` keeps literal `/../` segments.

## Designing a security regression

- Assert the security invariant, not only a status code: denied identity, final
  normalized location, absence or presence of a structural field, unchanged
  object state, or an exact benign result.
- Capture only values needed by later requests. Do not write tokens, personal
  data or response bodies into reports.
- Encode a malformed but non-triggering control alongside the suspected case.
- Run the same script against vulnerable and fixed builds by changing only the
  base URL.
- Keep state-changing methods in a clearly labeled lab or staging script; prefer
  no-op actions, inert markers and cleanup requests.
- Check every redirect step (`allow_redirects=False`) when the vulnerability
  crosses routing, origin or authentication boundaries; following redirects
  blindly hides the transition that matters.
- Use unique canaries so cached or pre-existing state cannot create a false
  positive.

## Chain structure

```text
fingerprint -> establish session -> reach boundary -> prove primitive -> verify state -> cleanup
```

At each response, assert the condition required by the next request. A final
success assertion cannot explain which earlier assumption failed.

## Safety rules

- Use an explicit base URL; never derive the destination from untrusted
  response data without validating scheme, host and port.
- Review POST/PUT/PATCH/DELETE requests and server-side side effects before
  replay.
- Set bounded timeouts and retries; never turn a chain into an unbounded
  brute-force loop.
- `requests` normalizes some bytes: for raw HTTP parser or smuggling cases use a
  raw socket harness (`smuggler`, a short `socket` script) in an isolated lab.
- Keep authentication material out of scripts and use dedicated test accounts
  with minimum privilege.

## Validation deliverable

1. the reviewed script with the target as a parameter and no embedded secrets
2. vulnerable, fixed and negative-control environment descriptions
3. an assertion at every capability transition
4. deterministic results with timestamps
5. side effects, cleanup and residual-state check
6. a redacted report appropriate for sharing
