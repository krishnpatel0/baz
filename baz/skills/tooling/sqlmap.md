---
name: sqlmap
description: sqlmap target syntax, non-interactive execution, and common validation/enumeration workflows.
---

# sqlmap CLI Playbook

Official docs:
- https://github.com/sqlmapproject/sqlmap/wiki/usage
- https://sqlmap.org

Canonical syntax:
`sqlmap -u "<target_url_with_params>" [options]`

High-signal flags:
- `-u, --url <url>` target URL
- `-r <request_file>` raw HTTP request input
- `-p <param>` test specific parameter(s)
- `--batch` non-interactive mode
- `--level <1-5>` test depth
- `--risk <1-3>` payload risk profile
- `--threads <n>` concurrency
- `--technique <letters>` technique selection
- `--forms` parse and test forms from target page
- `--cookie <cookie>` and `--headers <headers>` authenticated context
- `--timeout <seconds>` and `--retries <n>` transport stability
- `--tamper <scripts>` WAF/input-filter evasion
- `--random-agent` randomize user-agent
- `--ignore-proxy` bypass configured proxy
- `--banner`, `--current-user`, `--current-db`, `--dbs`, `-D <db> --tables`, `-D <db> -T <table> --columns`, `--count`
- `--flush-session` clear cached scan state

Agent-safe baseline for automation:
`sqlmap -u "https://target.tld/item?id=1" -p id --batch --level 2 --risk 1 --threads 5 --timeout 10 --retries 1 --random-agent`

Common patterns:
- Baseline injection check:
  `sqlmap -u "https://target.tld/item?id=1" -p id --batch --level 2 --risk 1 --threads 5`
- POST parameter testing:
  `sqlmap -u "https://target.tld/login" --data "user=admin&pass=test" -p pass --batch --level 2 --risk 1`
- Form-driven testing:
  `sqlmap -u "https://target.tld/login" --forms --batch --level 2 --risk 1 --random-agent`
- Minimal proof set (what triage needs):
  `sqlmap -r req.txt -p id --batch --banner --current-user --current-db --hostname`
- Enumerate DBs / tables (names only, when impact needs it):
  `sqlmap -r req.txt -p id --batch --dbs` · `sqlmap -r req.txt -p id --batch -D appdb --tables`
- Row count of one table instead of its contents:
  `sqlmap -r req.txt -p id --batch -D appdb -T users --count`

No `--dump` of user, credential, payment or PII tables on bug-bounty targets;
the count plus column names (`--columns`) proves reach.

Critical correctness rules:
- Always include `--batch` in automation to avoid interactive prompts.
- Keep target parameter explicit with `-p` when possible.
- Use `--flush-session` when retesting after request/profile changes.
- Start conservative (`--level 1-2`, `--risk 1`) and escalate only when needed.

Usage rules:
- Keep authenticated context (`--cookie`/`--headers`) aligned with manual validation state.
- Prefer metadata (`--banner`, `--count`, `--columns`) over any row extraction.
- Do not use `-h`/`--help` during normal execution unless absolutely necessary.

Failure recovery:
- If results conflict with manual testing, rerun with `--flush-session`.
- If blocked by filtering/WAF, reduce `--threads` and test targeted `--tamper` chains.
- If initial detection misses likely injection, increment `--level`/`--risk` gradually.

If uncertain, query web_search with:
`site:github.com/sqlmapproject/sqlmap/wiki/usage sqlmap <flag>`

## Baz defaults and evidence

- Traffic: sqlmap honours `http_proxy`, so requests land in the scan proxy; add `--proxy=http://127.0.0.1:48080` explicitly if you unset the env.
- Rate and safety: `--batch --delay=1 --threads=1 --risk=1 --level=2` first; raise `--level/--risk` only on a confirmed parameter. Avoid `--risk=3` on production (OR-based payloads can modify data).
- Feed exact requests: save one from `view_request` to `req.txt` and use `-r req.txt -p <param>` so cookies, headers and body match what the app expects.
- WAF: `--tamper=space2comment,between,randomcase` and friends — method in `exploitation/waf_bypass`.

## Reading results

| sqlmap says | Means | Do |
|---|---|---|
| "might be injectable" / "heuristic test shows" | a hint only | keep testing; not a finding |
| "is vulnerable" with a technique (boolean/time/error/UNION) | confirmed by sqlmap | reproduce one true/false (or 0 s/5 s) pair by hand in `evidence_steps` |
| Time-based only, on a slow endpoint | likely false positive from latency | rerun with `--time-sec=7` and compare against control timings |
| "all tested parameters do not appear to be injectable" | at this level/risk/technique | try other positions (headers, cookies, JSON keys, ORDER BY), not just more risk |
| DBMS banner, current user, DB name | the minimal proof set | stop there unless impact needs one table count (`exploitation/post_exploitation`) |

Do not run `--dump-all`, `--os-shell`, `--file-write` on bug-bounty targets
without explicit permission.

