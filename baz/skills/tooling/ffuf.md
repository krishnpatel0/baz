---
name: ffuf
description: ffuf fuzzing syntax with matcher/filter strategy and non-interactive defaults.
---

# ffuf CLI Playbook

Official docs:
- https://github.com/ffuf/ffuf

Canonical syntax:
`ffuf -w <wordlist> -u <url_with_FUZZ> [flags]`

High-signal flags:
- `-u <url>` target URL containing `FUZZ`
- `-w <wordlist>` wordlist input (supports `KEYWORD` mapping via `-w file:KEYWORD`)
- `-mc <codes>` match status codes
- `-fc <codes>` filter status codes
- `-fs <size>` filter by body size
- `-ac` auto-calibration
- `-t <n>` threads
- `-rate <n>` request rate
- `-timeout <seconds>` HTTP timeout
- `-x <proxy_url>` upstream proxy (HTTP/SOCKS)
- `-ignore-body` skip downloading response body
- `-noninteractive` disable interactive console mode
- `-recursion` and `-recursion-depth <n>` recursive discovery
- `-H <header>` custom headers
- `-X <method>` and `-d <body>` for non-GET fuzzing
- `-o <file> -of <json|ejson|md|html|csv|ecsv>` structured output

Agent-safe baseline for automation (the program's rate limit wins when it is lower; ~5–10 req/s per host is the bug-bounty default):
`ffuf -w wordlist.txt -u https://target.tld/FUZZ -mc 200,204,301,302,307,401,403,405 -ac -t 5 -rate 10 -timeout 10 -noninteractive -of json -o ffuf.json`

Common patterns:
- Basic path fuzzing:
  `ffuf -w /path/wordlist.txt -u https://target.tld/FUZZ -mc 200,204,301,302,307,401,403 -ac -t 5 -rate 10 -noninteractive`
- Vhost fuzzing:
  `ffuf -w vhosts.txt -u https://target.tld -H 'Host: FUZZ.target.tld' -fs 0 -ac -noninteractive`
- Parameter value fuzzing:
  `ffuf -w values.txt -u 'https://target.tld/search?q=FUZZ' -mc all -fs 0 -ac -t 5 -rate 10 -noninteractive`
- POST body fuzzing (injection payloads into one field, as your own account — never password guessing):
  `ffuf -w /opt/wordlists/fuzz/<list>.txt -u https://target.tld/api/profile -X POST -H 'Content-Type: application/x-www-form-urlencoded' -H 'Cookie: session=<yours>' -d 'bio=FUZZ' -mc all -ac -rate 5 -noninteractive`
- Recursive discovery:
  `ffuf -w dirs.txt -u https://target.tld/FUZZ -recursion -recursion-depth 2 -ac -t 5 -rate 10 -noninteractive`
- Proxy-instrumented run:
  `ffuf -w wordlist.txt -u https://target.tld/FUZZ -x http://127.0.0.1:48080 -mc 200,301,302,403 -ac -noninteractive`

Critical correctness rules:
- `FUZZ` must appear exactly at the mutation point in URL/header/body.
- If using `-w file:KEYWORD`, that same `KEYWORD` must be present in URL/header/body.
- Always include `-noninteractive` in agent/script execution to prevent ffuf console mode from swallowing subsequent shell commands.
- Save structured output with `-of json -o <file>` for deterministic parsing.

Usage rules:
- Prefer explicit matcher/filter strategy (`-mc`/`-fc`/`-fs`) over default-only output.
- Start conservative (`-rate`, `-t`) and scale only if target tolerance is known.
- Do not use `-h`/`--help` during normal execution unless absolutely necessary.

Failure recovery:
- If ffuf drops into interactive mode, send `C-c` and rerun with `-noninteractive`.
- If response noise is too high, tighten `-mc/-fc/-fs` instead of increasing load.
- If runtime is too long, lower `-rate/-t` and tighten scope.

If uncertain, query web_search with:
`site:github.com/ffuf/ffuf <flag> README`

Alternate tool for path/file enumeration: `dirsearch -u <url> -e php,html,js,json`
ships with curated wordlists, sane defaults, and built-in recursion. Reach
for ffuf when you need surgical fuzzing of any input position (header,
body, vhost) or precise filter control; reach for dirsearch for a quick
broad sweep with no setup.

## Wordlists in the Baz sandbox

| Job | `-w` |
|---|---|
| Directories | `/opt/wordlists/discovery/short.txt` → `medium.txt` → `large.txt` |
| Files | `/opt/wordlists/discovery/files.txt`, `quickhits.txt`, `backup.txt` |
| APIs | `/opt/wordlists/discovery/api.txt`, `api-endpoints.txt`, `graphql.txt`, `spring-boot.txt` |
| Parameters | `/opt/wordlists/params/all.txt` (prefer `arjun`/`x8` for parameter discovery) |
| Vhosts | `/opt/wordlists/dns/small.txt` with `-H 'Host: FUZZ.target.com'` |
| Payloads | `/opt/wordlists/fuzz/` (LFI, XSS, SQLi, special chars) |

## Reading results

| You see | Means | Do |
|---|---|---|
| Hundreds of hits with the same size/words | soft-404 / catch-all (SPA, wildcard vhost) | `-ac`, or `-fs <size>` / `-fw <words>` / `-fr 'Not Found'` from a random baseline request |
| Sizes vary by a few bytes on every hit | reflected path or timestamp in the page | filter on words/lines (`-fw`, `-fl`) instead of size |
| Everything 403 | WAF or path-level deny | check one hit manually; see `reconnaissance/origin_and_waf`, `vulnerabilities/proxy_path_confusion` |
| 429s / sudden 0-byte responses | rate limited or banned | stop, lower `-rate`, never rotate IPs |
| 301 to the same path + `/` | directory exists | recurse there |
| 200 on `.git/`, `.env`, `backup.zip` | a lead, not a finding | fetch and confirm content (`information_disclosure`) |

Every hit is a lead: open it (`curl`/browser tool), confirm content, then test it
with the relevant class skill. ffuf runs direct, not through the scan proxy (bulk
fuzzing would bury test traffic and turn upstream TLS failures into fake 502s), so
its hits are in its own output file; the `curl` you confirm a hit with is captured.
Add `-x http://127.0.0.1:48080` only when you want a small run in `list_requests`.

