---
name: penetration-testing-with-baz
description: Pentest a web app, API, codebase, repository, URL, domain, or IP with Baz — autonomous AI penetration testing that exploits and proves vulnerabilities (OWASP Top 10 and beyond — injection, XSS, SSRF, auth/access-control flaws, IDOR, business logic) instead of just flagging them. Runs locally in a Docker sandbox with your own LLM key, and returns validated findings with proof-of-concept exploits (Markdown, JSON, CSV, SARIF). Use when the user asks to pentest, hack, security-scan, security-audit, or find vulnerabilities in an app, API, website, or repo.
license: Apache-2.0
metadata:
  author: usebaz
  homepage: https://docs.baz.ai
---

# Run a Baz pentest

Baz runs autonomous AI pentesting agents that dynamically exploit a target and only report findings validated with a working proof-of-concept. It runs **locally only**: your machine, a Docker sandbox, and your own LLM key (or a ChatGPT subscription via `baz auth login chatgpt`). There is no hosted service. Source: [github.com/krishnpatel0/baz](https://github.com/krishnpatel0/baz).

---

# Running Baz

## Prerequisites

1. **Docker running** — check with `docker info`. The sandbox image is built locally, never pulled: `docker images baz-sandbox` must list `baz-sandbox:dev`.
2. **Baz installed from source** — check with `uv run --project "$BAZ_DIR" baz --version`. Install if missing (it is not published to any package index):
   ```bash
   git clone https://github.com/krishnpatel0/baz.git && cd baz && uv sync
   docker build -f containers/Dockerfile -t baz-sandbox:dev .
   export BAZ_DIR="$PWD"   # the Baz folder; every command below runs through it
   ```
   Baz is not on `PATH`: run every command as `uv run --project "$BAZ_DIR" baz ...` (plain `uv run baz ...` works only inside the Baz folder). Paths like `./` stay relative to where you run it.
3. **LLM configured** — two environment variables:
   ```bash
   export BAZ_LLM="openrouter/z-ai/glm-5.3"      # any LiteLLM model id (openai/..., anthropic/..., openrouter/...)
   export LLM_API_KEY="<provider api key>"
   ```
   Ask the user for these if unset. Never hardcode or commit keys.

## Running a scan

Always use `-n` (non-interactive/headless) — the default TUI blocks agents. Always set `--max-budget` unless the user says otherwise.

```bash
# Local code (white-box), run from the project folder
uv run --project "$BAZ_DIR" baz -n -t ./ --scan-mode standard --max-budget 10

# Deployed app / API (black-box)
uv run --project "$BAZ_DIR" baz -n -t https://staging.example.com --max-budget 20

# Repo + deployed app together (best coverage)
uv run --project "$BAZ_DIR" baz -n -t https://github.com/org/app -t https://staging.example.com

# Focused testing with credentials or scope hints
uv run --project "$BAZ_DIR" baz -n -t https://app.example.com \
  --instruction "Use credentials user@example.com:pass123. Focus on IDOR and auth bypass."

# API spec as a first-class target (OpenAPI/Swagger or a Postman collection export)
uv run --project "$BAZ_DIR" baz -n -t ./openapi.yaml -t https://api.staging.example.com

# Many targets from a file, one per line
uv run --project "$BAZ_DIR" baz -n --target-list ./targets.txt --max-budget 30

# Give the agents a file to work with (wordlist, spec, notes) without making it a target
uv run --project "$BAZ_DIR" baz -n -t https://staging.example.com --workspace-file ./wordlist.txt --max-budget 20
```

A local path passed with `-t` is mounted into the sandbox **writable** — the agents can read and modify it, so point at a clean checkout, not uncommitted work you care about.

Key flags:

| Flag | Meaning |
|---|---|
| `-t, --target` | URL, repo URL, local path, domain, IP, OpenAPI/Postman spec, or `postman://<uuid>`. Repeatable. |
| `--target-list PATH` | File of targets, one per line (`#` comments allowed). Repeatable, combines with `-t`. |
| `-n, --non-interactive` | Headless, exits on completion. Required for agents. |
| `-m, --scan-mode` | `quick` (minutes) / `standard` (~30 min) / `deep` (hours, default). |
| `--instruction` / `--instruction-file` | Credentials, focus areas, scope rules. |
| `--workspace-file PATH[:DEST]` | Copy a file from this machine into `/workspace` before the scan, for a wordlist, a spec, or notes. Repeatable. |
| `--max-budget USD` | Hard LLM spend cap; scan wraps up cleanly at the limit. |
| `--max-turns N` | Per-agent turn cap (default 500). |
| `--fail-on SEVERITY` | Headless only: exit `2` only for findings at or above `critical`/`high`/`medium`/`low`/`info`. Default: any finding. |
| `-r`, `--resume RUN_NAME` | Resume a prior run from `baz_runs/`, with its agent history and targets. Cannot be combined with `-t`. |
| `--scope-mode` | For code targets: `auto` (diff-scope in CI/headless), `diff` (force changed files only), `full` (whole tree). |
| `--diff-base REF` | Branch or commit that `diff` scope compares against. Defaults to the repo's default branch. |

Scans take minutes (`quick`) to hours (`deep`). Run them in the background and poll for completion rather than blocking.

### Exit codes (headless)

- `0` — finished with no validated vulnerabilities **in what was analyzed** (with `--fail-on`, none at or above the threshold; lower ones are still in the artifacts)
- `1` — fatal error (missing env vars, Docker down, bad config)
- `2` — vulnerabilities found (with `--fail-on`, at least one at or above that severity)

A `0` is not proof of full coverage: if `--max-budget`/`--max-turns` is reached before the scan completes, it wraps up early and still exits `0`. When you need assurance the scan finished, give it enough budget and check `baz_runs/<run>/run.json`: a hard budget stop leaves `status: "stopped"`, but an agent that wrapped up early on a budget *warning* still calls `finish_scan` and records `"completed"` — so also sanity-check the run's cost against `--max-budget` and the report's stated coverage before treating a clean result as full coverage.

### Reading results

Artifacts land in `baz_runs/<run-name>/`:

| File | Contents |
|---|---|
| `penetration_test_report.md` | Executive report — read this first. |
| `vulnerabilities/*.md` | One file per validated finding, with PoC and remediation. |
| `vulnerabilities.json` / `vulnerabilities.csv` | All findings as structured JSON / CSV index. |
| `findings.sarif` | SARIF 2.1.0 for GitHub code scanning / ASPM ingestion. |
| `run.json` | Run metadata, status, targets, usage/cost. |

---

## Reporting & next steps

Summarize findings by severity (critical/high/medium/low/info) and include the PoC evidence. To remediate and verify fixes, use the **fix-security-vulnerabilities-with-baz** skill. To wire scanning into CI/CD, use the **ci-security-scanning-with-baz** skill.

## Safety

Only scan targets the user owns or is authorized to test. Baz does not verify ownership for you: confirm authorization yourself if the target looks like third-party infrastructure.
