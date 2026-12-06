<div align="center">

<img src=".github/baz-banner.png" alt="Baz — autonomous AI pentesting agents" width="100%">

<br/>

**Baz** (बाज़, *falcon*) — a team of AI agents that hunt, exploit, prove and report real vulnerabilities.

<br/>

<a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-3b82f6?style=flat-square" alt="License"></a>
<img src="https://img.shields.io/badge/python-3.12+-f97316?style=flat-square&logo=python&logoColor=white" alt="Python">
<img src="https://img.shields.io/badge/sandbox-Kali%20%2B%20Docker-0f172a?style=flat-square&logo=docker&logoColor=white" alt="Sandbox">
<img src="https://img.shields.io/badge/skills-161-f59e0b?style=flat-square" alt="Skills">
<img src="https://img.shields.io/badge/disclosed%20reports-15%2C219-64748b?style=flat-square" alt="Knowledge">
<img src="https://img.shields.io/badge/bug%20bounty-H1%20%C2%B7%20Bugcrowd%20%C2%B7%20Intigriti%20%C2%B7%20YWH-22c55e?style=flat-square" alt="Programs">

<br/>

[Quick Start](#-quick-start) •
[Program mode](#-bug-bounty-program-mode---program) •
[Self-hosted mode](#-self-hosted-program-mode---selfhosted) •
[How it works](#-how-a-scan-works) •
[Skills](#-skills-161) •
[Outputs](#-what-a-run-produces) •
[Config](#%EF%B8%8F-configuration)

</div>

---

## 🦅 Overview

Baz runs a team of LLM agents against your target — a web app, API, domain or
wildcard, IP, repository, local directory, API spec, mobile app or smart
contract — inside a Kali sandbox. A root agent plans and delegates.
Specialists test one thing each. Each confirmed finding is filed with evidence
that the harness re-runs itself before the finding counts.

**The report is the product.** Baz aims for a submission a triager accepts on
first read, with evidence they can check in thirty seconds.

- **Bug-bounty program mode.** Point it at a HackerOne, Bugcrowd, Intigriti or
  YesWeHack program page; it imports the scope and rules and tests only what
  the program allows.
- **Full-coverage pentest loop.** Recon first, then testing waves by bug class
  across every in-scope host. `finish_scan` refuses while anything is untested.
- **Proof, not signatures.** Evidence steps are re-run at filing time, and
  findings are re-verified in a fresh container when the scan ends.
- **Cold review.** Two independent reviewers (a triager and a skeptic) check
  every finding. Access-control and auth bugs are replayed from a second account.
- **Learns across runs.** Proven bugs become shared patterns that are re-tested
  on every new target.
- **161 skills** tuned from 15,219 disclosed bug-bounty reports.

<div align="center">
  <img src=".github/screenshot.png" alt="Baz Demo" width="1000" style="border-radius: 16px;">
</div>

## 🚀 Quick Start

**Prerequisites:** Docker (running), [uv](https://docs.astral.sh/uv/), and an API key for any
[LiteLLM-supported provider](https://docs.litellm.ai/docs/providers).

```bash
git clone https://github.com/krishnpatel0/baz.git && cd baz
uv sync
docker build -f containers/Dockerfile -t baz-sandbox:dev .   # the sandbox image (built locally, never pulled)

export BAZ_LLM="openrouter/z-ai/glm-5.3"
export LLM_API_KEY="your-api-key"

uv run baz --target https://your-app.com
```

Run every `baz` command through `uv run` from the repository folder: Baz is
installed into the project's own environment by `uv sync`, not onto your `PATH`.

Results go to `baz_runs/<run-name>`. Your configuration is saved to
`~/.baz/cli-config.json`, and API keys stay there, never in the repository.

**Updating:** `uv run baz --update` pulls Baz's latest `main` (it refuses while you have uncommitted changes, and never rewrites local commits), runs `uv sync` when dependencies changed, and tells you to rebuild the image when `containers/` changed. Baz also checks once a day and shows a notice when there is something new.

---

## 🎛️ Ways to run

```bash
# Web app, domain/wildcard, IP
uv run baz --target https://your-app.com
uv run baz --target example.com
uv run baz --target 192.168.1.42

# Source code: local directory or repository (white-box)
uv run baz --target ./my-project
uv run baz --target https://github.com/org/repo

# Source + deployed app together
uv run baz -t https://github.com/org/app -t https://staging.your-app.com

# API contract: OpenAPI/Swagger, Postman export, or a live Postman collection
uv run baz --target ./openapi.yaml --target https://api.your-app.com
uv run baz --target "postman://<collection-uuid>?env=<environment-uuid>"   # needs POSTMAN_API_KEY

# Targets from a file
uv run baz --target-list ./targets.txt
```

### 🎯 Bug-bounty program mode (`--program`)

```bash
uv run baz --program https://hackerone.com/<program>
uv run baz --program https://bugcrowd.com/<program> --target extra.example.com
```

Baz imports the program page (HackerOne, Bugcrowd, Intigriti, YesWeHack):

- In-scope, bounty-eligible web assets become targets. You can add more with `--target`.
- Apps, contracts and other assets go to specialist agents (mobile, web3, reverse engineering).
- The full policy is written to `/workspace/program/policy.md`, and every agent
  follows it: rate limits, required headers and user agent, banned techniques,
  and bug types that don't pay.
- Out-of-scope hosts are never tested.
- An account agent registers the test accounts (an attacker, a victim, one per
  role) and confirms them by email, so testers log in instead of signing up.
- HackerOne needs `H1_API_USERNAME` and `H1_API_TOKEN`.

### 🏠 Self-hosted program mode (`--selfhosted`)

```bash
uv run baz --selfhosted https://docs.readme.com/main/docs/bug-bounty-program
uv run baz --selfhosted https://www.fastmail.com/bug-bounty/ --instruction "focus on IDOR"
```

For programs a company runs itself, with no platform and no API. Needs no keys.

- Before anything is tested, the root agent reads the page and the policy pages
  it links to (scope, rules, rewards, FAQ, `security.txt`), using the browser
  when the page is rendered by JavaScript.
- It writes the full policy and its extraction to `/workspace/program/policy.md`:
  scope, exclusions, reward table, testing rules, required headers, account
  rules, and where to report.
- It installs the scope with `set_program_scope`. From then on, out-of-scope
  hosts are refused and the coverage matrix tracks only in-scope ones.
- Hunting then runs exactly as in `--program` mode.
- The scope is saved under `~/.baz/programs/selfhosted/<site>/`. The next scan
  of the same program, or a resumed one, starts from it.
- Baz never submits anything. Each report says where the program wants it sent.

### Scan modes and scope

| Option | What it does |
|---|---|
| `-m quick` | Time-boxed, high-impact classes first; good for CI |
| `-m standard` | Routine, systematic testing |
| `-m deep` (default) | Everything: full recon, every class on every host, a 0-day agent for key products |
| `--scope-mode diff --diff-base origin/main` | Review only what a change set introduced or newly exposed |
| `--instruction "..."` / `--instruction-file` | Focus areas, credentials, rules |
| `--skills idor,mass_assignment` | Preload skills into the root agent |
| `--skills-dir PATH` | Add or override skills (`<category>/<name>.md`) |
| `--workspace-file ./wordlist.txt:lists/w.txt` | Put a file in the sandbox workspace |
| `--max-budget USD` / `--max-turns N` | Stop cleanly at a cost or turn limit |
| `-r [RUN]` | Resume a previous run with its full agent graph and history |
| `-n` / `--fail-on high` | Headless; exit code 2 on findings at or above a severity |

### Other commands

```bash
uv run baz view [RUN]              # local dashboard: findings, live agent map, past runs
uv run baz auth login chatgpt      # run on a ChatGPT subscription (BAZ_LLM=chatgpt/<model>)
uv run baz knowledge ...           # build or inspect the disclosed-report / payload library
uv run baz completions zsh         # shell completion (zsh, bash, fish)
```

---

## ✨ How a scan works

1. **Recon** (in parallel from the first turn):
   - **Host agent:** subfinder, crt.sh, dnsx, httpx, tlsx, naabu, Shodan/InternetDB, and origin IPs behind the CDN.
   - **URL agent:** gau, waybackurls, katana, JavaScript and source-map mining, hidden parameters.
   - **Leak hunter:** dorks, GitHub and paste leaks, cloud buckets, archived `.env`/`.git` files.

   Everything goes to `/workspace/recon/<domain>/` and the surface inventory.
2. **Continuous hunters** run alongside the testing:
   - **Hidden-surface fuzzer:** builds a wordlist from the target itself, plus the Assetnote lists and kiterunner.
   - **1-day hunter:** turns fingerprints into the CVE queue, sources public exploits from nuclei, Exploit-DB, GitHub PoC indexes and Metasploit, checks each one with `poc-vet`, and turns it into a proof-only PoC.
   - **Takeover sweep:** looks for dangling CNAMEs and dead NS delegations.
   - **0-day agent (deep scans):** variant analysis and pre-auth review of key products.
3. **Leads and access.** Verifies secrets and leaks, attempts 401/403 bypass, and tests Host-header routing and WAF origin bypass.
4. **Testing waves by class.** Specialists own batches of hosts per bug class,
   using the browser for client-side classes.
5. **Loop.** The coverage matrix (hosts × 15 classes, plus open leads) drives
   re-dispatch until nothing is owed.
6. **Finish.** Replay from a second account, a scribe that writes shared
   memory, a chain review, a threat-model review, then fresh-container
   re-verification.

About six agents run at once, at roughly 5 requests per second per host. Agents back off on 429s
and never repeat a sweep.

### Agent toolkit

- **Caido proxy:** every request is captured and replayable.
- **Sandbox Chromium:** 20 Playwright tools plus devtools, a tab per agent,
  and isolated identities for two-account IDOR tests.
- **Shell and Python:** run exploits in a Kali image with about 150 tools: nuclei, sqlmap,
  dalfox, ffuf, kiterunner, jwt_tool, ysoserial/phpggc, interactsh, trufflehog,
  gitleaks, opengrep, jadx/apktool/frida, Foundry/slither, impacket/netexec and more.
- **Intel:** `tech_detect`, a CVE queue with KEV, EPSS, nuclei templates and PoC links,
  and an offline library of 15,219 disclosed reports and 1,024 payload sections.
- **Test accounts and mail** (`test_accounts`, `read_mail`), OAST via interactsh.
- **Shared notes, todos, coverage rows and a threat model** across the agent team.
- **Your own MCP servers** from `~/.baz/mcp-servers.json` (`--mcp-server`, `--mcp-exclude`).

---

## 🧠 Skills (161)

Skills are markdown playbooks that agents load on demand. Each one gives
concrete commands for the sandbox, real disclosed cases, a proof standard and
triage reality: what programs accept and what they reject.

| Category | Covers |
|---|---|
| **Vulnerabilities** | XSS, SQLi, NoSQLi, SSTI, XXE, RCE, argument injection, SSRF, path traversal/LFI, client-side path traversal, open redirect, CORS, CSRF, clickjacking/browser security, postMessage, prototype pollution, dangling markup, markup/Markdown renderers, HTML and email injection, header injection, cache poisoning, request smuggling, HTTP/2 desync, IDOR, BFLA, API authz matrices, mass assignment, authentication and JWT, account takeover, team/invitation flows, business logic, race conditions, rate-limit bypass, insecure file uploads, deserialization, insecure randomness, crypto failures, information disclosure, LDAP and query-language injection (Solr, Elasticsearch), GraphQL, subdomain takeover, semantic confusion, LLM prompt injection, agentic-system security, and more |
| **Protocols** | OAuth, OpenID, SAML, GraphQL, gRPC, WebSocket |
| **Frameworks** | Next.js, Django, Laravel, Spring Boot, ASP.NET, FastAPI, NestJS, and more |
| **Technologies** | Firebase, Supabase, Auth0, WordPress, Grafana/Prometheus, CI/CD pipelines, Electron, exposed services, Active Directory, data platforms (Airflow, Jupyter, Superset, Kibana, …), LLM applications |
| **Cloud** | AWS, Azure, GCP, Kubernetes |
| **Reconnaissance** | Asset discovery, Shodan, JavaScript analysis, search dorks, secret validation, hidden surface, origin and WAF, infrastructure lifecycle |
| **Exploitation** | 1-day version hunting, 0-day hunting, PoC engineering, product exploits, blind/OOB, WAF bypass, 403 bypass, deserialization gadgets, post-exploitation proof |
| **Mobile, host, web3** | Android and iOS apps, desktop apps, sandbox escape, Linux privilege escalation, firmware, Solidity, DeFi, Solana |
| **Tooling and modes** | Exact usage for nuclei, ffuf, katana, httpx, naabu, nmap, sqlmap, opengrep and the browser tools; quick, standard, deep and diff scan modes |

**Proof rules built into every skill:**
- Use your own two accounts.
- Prove RCE with one harmless command.
- Show cloud role names, never credentials.
- Show SQL version, user and counts, never dumps.
- Collect only page URL and title from blind XSS.
- No password guessing, CAPTCHA bypass, persistence, lateral movement or package
  publishing unless the program allows it.

The list is in [`baz/skills/README.md`](baz/skills/README.md).

---

## 📦 What a run produces

- **Validated findings**, each with a working reproduction, CVSS and a counterevidence pass.
- **Evidence bundles:** rendered screenshots with the address bar and console, `.http`
  request/response pairs, downloads, impact samples and a timeline.
- **Exports:** HackerOne and Immunefi markdown, `assets.zip`, SARIF, and PDF via the viewer.
- **Dependency CVEs** from lockfiles, with a reachability verdict.
- **`run_stats.md`:** steps by category, cost, prompt size and waste flags.

## 🔁 CI/CD (GitHub Actions)

```yaml
name: baz-penetration-test
on: pull_request
jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with: { fetch-depth: 0 }
      - name: Install Baz
        run: |
          git clone https://github.com/krishnpatel0/baz.git /tmp/baz
          cd /tmp/baz && uv sync && docker build -f containers/Dockerfile -t baz-sandbox:dev .
      - name: Run Baz
        env:
          BAZ_LLM: ${{ secrets.BAZ_LLM }}
          LLM_API_KEY: ${{ secrets.LLM_API_KEY }}
        run: uv run --project /tmp/baz baz -n -t ./ --scan-mode quick --fail-on high
```

In CI, quick reviews are scoped to the pull request's changed files automatically.

## ⚙️ Configuration

```bash
export BAZ_LLM="openrouter/z-ai/glm-5.3"
export LLM_API_KEY="your-api-key"
export LLM_API_BASE="..."          # local models (Ollama, LM Studio)

# Optional
export SHODAN_API_KEY="..."        # Shodan recon (InternetDB works without it)
export BAZ_GITHUB_TOKEN="..."      # GitHub API limits for leak hunting (an ambient GITHUB_TOKEN is never passed in)
export PDCP_API_KEY="..."          # vulnx CVE-lookup rate limit
export H1_API_USERNAME="..." H1_API_TOKEN="..."   # --program on HackerOne
export POSTMAN_API_KEY="..."       # postman:// targets

# Identities the agents sign up and log in with (codes are read over IMAP)
export BAZ_RESEARCH_EMAIL="you.research@gmail.com"     # first address, except on HackerOne programs
export BAZ_RESEARCH_EMAIL_APP_PASSWORD="..."           # Gmail app password (IMAP), never the account password
export BAZ_MAIL_USER="you@gmail.com"                   # mailbox your platform alias forwards to
export BAZ_MAIL_APP_PASSWORD="..."                     # its app password
export BAZ_GOOGLE_PLAY_EMAIL="you.research@gmail.com"  # Google Play account for Android app downloads
export BAZ_GOOGLE_PLAY_AAS_TOKEN="aas_et/..."          # its Play token (apkeep --oauth-token prints it)
```

Values set this way are saved to `~/.baz/cli-config.json` on the next run, so
they only need to be set once; you can also edit that file directly. Keys and
tokens are passed into the sandbox as environment variables and never appear
in prompts, notes or reports.

Any [LiteLLM provider](https://docs.litellm.ai/docs/providers) works, including
OpenRouter, Vercel AI Gateway, Anthropic, OpenAI, Vertex AI, Bedrock, Azure,
NVIDIA NIM and local models.

## 🤖 From your coding agent

```bash
npx skills add krishnpatel0/baz
```

This installs agent skills for running pentests, fixing findings and CI scanning. See [`AGENTS.md`](AGENTS.md).

## 📚 Documentation

Build, run and configuration notes are in [`BAZ.md`](BAZ.md).

## 🙏 Acknowledgements

Baz is a fork of [Strix](https://github.com/usestrix/strix), distributed under the Apache
License 2.0, with the original copyright notices and `LICENSE` retained. It builds on
[LiteLLM](https://github.com/BerriAI/litellm), [Caido](https://github.com/caido/caido),
[Nuclei](https://github.com/projectdiscovery/nuclei), [Playwright](https://github.com/microsoft/playwright)
and [Bubble Tea](https://github.com/charmbracelet/bubbletea).

This is a private fork; outside contributions are not accepted.

> [!WARNING]
> **Authorized use only.** Baz actively tests the targets you give it. Only run it against systems you own or have
> **explicit, written permission** to test, and stay within scope and program rules. You alone are responsible for
> authorization and legal compliance. Baz is provided "as is", without warranty.
