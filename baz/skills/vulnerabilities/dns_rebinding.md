---
name: dns_rebinding
description: DNS rebinding — defeating SSRF allowlists that resolve once and fetch later, and attacking localhost/internal services from a victim's browser
---

# DNS Rebinding

Two shapes:

1. **Server-side (SSRF filter bypass).** The app resolves a hostname, checks the IP
   is public, then resolves again to fetch. Your domain answers public IP first,
   `127.0.0.1`/`169.254.169.254` second. Time-of-check/time-of-use on DNS.
2. **Client-side (browser).** A victim visits your page; your hostname rebinds to
   `127.0.0.1` or an intranet IP; the browser treats it as same-origin with your
   page, so your script reads the local service (dev servers, debuggers, routers,
   MCP/AI tool servers, `--inspect` ports) if that service does not check `Host`.

## Attack surface

- Server-side: webhook URLs, URL previews/unfurlers, image/PDF fetchers, import-from-URL, OAuth/OIDC discovery URLs, "test connection" buttons — anywhere `ssrf` applies **and** a blocklist rejected `127.0.0.1` directly.
- Client-side: services on `localhost` with no auth that trust same-origin: Node `--inspect`, Jupyter, Electron/desktop helpers, local AI/MCP servers, IoT/router admin, dev servers (webpack, Vite), Docker API on 2375.

## Detection — probe and signal

Use a rebinding resolver whose answers you control. Public options include
`rbndr.us` (`7f000001.<public-ip-hex>.rbndr.us` alternates between the two IPs
each lookup) or `1u.ms` (`make-1.2.3.4-rebind-127.0.0.1-rr.1u.ms`); a self-hosted
`singularity` instance gives full control. Pair each with your own listener so
you can see which IP was used.

| Probe | Vulnerable signal |
|---|---|
| SSRF sink rejects `http://127.0.0.1/` | baseline: blocked |
| Same sink with `http://<public>-rebind-127.0.0.1.<resolver>/` repeated 10–30 times | at least one response containing localhost/internal content (rebinding is probabilistic — repeat) |
| Same with `169.254.169.254` as the second answer and the metadata path | cloud metadata returned (see `ssrf`, `cloud/aws`) |
| Response time pattern: check-then-fetch with a delay (DNS TTL 0) | timing shows two lookups — confirm with resolver logs |
| Client-side: target local service responds to a request with `Host: attacker-domain` | no Host validation → rebinding-readable (check this directly with `curl -H 'Host: evil.tld' http://127.0.0.1:PORT/` on a lab copy) |

Defences you'll meet: IP pinning (resolve once, connect to that IP), `Host`
header validation on local services, Private Network Access preflights in
Chromium. A pinned resolver defeats shape 1; test that before investing.

Reference: `search_payload_reference(query="dns rebinding", topic="dns_rebinding")`.

## Real-world patterns

`search_disclosed_reports(query="dns rebinding")`:

- PortSwigger #3176157 — DNS rebinding SSRF in an MCP server tool reached the internal network.
- Nextcloud #2115212, Concrete CMS #1369312, Rocket.Chat #3473145 — SSRF mitigations bypassed by rebinding.
- Omise #1716069 — `/test/webhooks` vulnerable to rebinding.
- Internet Bug Bounty (Node.js) #1714979 — DNS rebinding against `--inspect`.

## Proof standard

- Server-side: the blocked direct request, the rebinding request(s), and a response body containing internal-only content, plus resolver/listener logs showing both answers were served. Report the attempt count needed.
- Client-side: hosted PoC, victim browser (your machine/lab) running the vulnerable local service, and your listener receiving data read from it.

## Anti-patterns

- Declaring rebinding from one lucky response without resolver logs (could be a cached or different path).
- Client-side reports against services that require auth or validate `Host`.
- Leaving rebinding loops hammering a production fetcher; 30 attempts is plenty to show the race.
