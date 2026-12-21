<div align="center">

<img src=".github/baz-banner.png" alt="Baz — autonomous AI pentesting agents" width="100%">

<br/>

**Baz** (बाज़, *falcon*) — a team of AI agents that hunt, exploit, prove and report real vulnerabilities.

<br/>

<a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-3b82f6?style=flat-square" alt="License"></a>
<img src="https://img.shields.io/badge/python-3.12+-f97316?style=flat-square&logo=python&logoColor=white" alt="Python">
<img src="https://img.shields.io/badge/sandbox-Kali%20%2B%20Docker-0f172a?style=flat-square&logo=docker&logoColor=white" alt="Sandbox">
<img src="https://img.shields.io/badge/skills-190-f59e0b?style=flat-square" alt="Skills">
<img src="https://img.shields.io/badge/disclosed%20reports-11%2C420-64748b?style=flat-square" alt="Knowledge">
<img src="https://img.shields.io/badge/bug%20bounty-H1%20%C2%B7%20Bugcrowd%20%C2%B7%20Intigriti%20%C2%B7%20YWH-22c55e?style=flat-square" alt="Programs">

<br/>

[Quick Start](#-quick-start) •
[Program mode](#-bug-bounty-program-mode---program) •
[How it works](#-how-a-scan-works) •
[Evidence](#-reports-and-evidence) •
[Skills](#-skills-190) •
[Config](#%EF%B8%8F-configuration)

</div>

---

## 🦅 Overview

Baz runs a team of LLM agents against your target — a web app, API, domain or
wildcard, IP, repository, local directory, API spec, mobile app or smart
contract — inside a Kali sandbox. A root agent plans and delegates, specialists
hunt, and every finding is proven and reviewed before it counts. You can steer
the scan at any time: your instructions outrank every built-in default.

**The report is the product.** Baz aims for a submission a triager accepts on
first read: real impact shown literally, screenshots they can check in thirty
seconds, and a PoC that is the exact script that ran.

- **Bug-bounty native.** Point it at a HackerOne, Bugcrowd, Intigriti or
  YesWeHack program, or a company's own policy page; it imports the scope and
  tests only in-scope assets.
- **Hunts like a researcher.** Recon, hidden-surface and dork agents run all
  scan long while deep-dive agents own one feature each, chase every lead and
  chain findings into higher impact.
- **Proof, not signatures.** Evidence is captured live while the bug is
  reproduced, the PoC is re-run at filing, and every finding is re-verified in a
  fresh container when the scan ends.
- **Honest impact and severity.** Extracted data appears in the report;
  findings are escalated after filing; an independent reviewer checks each one
  and the root agent sets the final severity for the target.
- **You stay in the loop.** Agents hand you their live browser tab at a CAPTCHA
  or SMS step and take it back when you're done.
- **Learns across runs.** Proven bugs become shared patterns re-tested on every
  new target.
- **190 skills** built from 11,420 full-text disclosed reports, audit findings
  and researcher write-ups — web, API, cloud, mobile, host and web3.

<div align="center">
  <img src=".github/screenshot.png" alt="Baz Demo" width="1000" style="border-radius: 16px;">
</div>

## 🚀 Quick Start

**Prerequisites:** Docker (running), [uv](https://docs.astral.sh/uv/), and either an API key for any
[LiteLLM-supported provider](https://docs.litellm.ai/docs/providers) or a ChatGPT subscription.

```bash
git clone https://github.com/krishnpatel0/baz.git && cd baz
uv sync
docker build -f containers/Dockerfile -t baz-sandbox:dev .   # the sandbox image (built locally, never pulled)

export BAZ_LLM="openrouter/z-ai/glm-5.3"
export LLM_API_KEY="your-api-key"
# or: uv run baz auth login chatgpt   and   export BAZ_LLM="chatgpt/<model>"

uv run baz --target https://your-app.com
```

Run every `baz` command through `uv run` from the repository folder: `uv sync`
installs Baz into the project's own environment, not onto your `PATH`.

Results go to `baz_runs/<run-name>/`. Configuration is saved to
`~/.baz/cli-config.json`; keys stay there, never in the repository.

**Updating:** `uv run baz --update` pulls the latest `main` (it refuses while you
have uncommitted changes and never rewrites local commits), runs `uv sync` when
dependencies changed, and tells you to rebuild the image when `containers/`
changed. If a rebuild reports missing tools after a network hiccup, rebuild with
`--build-arg TOOLS_REFRESH=$(date +%s)` to rerun the download steps.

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

- In-scope, bounty-eligible web assets become targets; add more with `--target`.
- Apps, contracts, extensions and other assets go to specialist agents.
- Out-of-scope hosts are filtered from every host list and never tested.
- Scans run on scope alone. The program's policy text and testing requirements
  (required headers such as `H1-<username>`, rate limits, account rules) are
  saved to `~/.baz/programs/<platform>-<program>/policy.md` for you, but not
  given to the agents. Pass any rule you want applied with `--instruction`.
- An account agent signs up an attacker, a victim and one account per role
  with your research identities and confirms them by email.
- HackerOne needs `H1_API_USERNAME` and `H1_API_TOKEN`.

### 🏠 Self-hosted program mode (`--selfhosted`)

```bash
uv run baz --selfhosted https://docs.readme.com/main/docs/bug-bounty-program
uv run baz --selfhosted https://www.fastmail.com/bug-bounty/ --instruction "focus on IDOR"
```

For programs a company runs itself, with no platform and no API. Needs no keys.

- The root agent reads the page and the pages it links to (scope, FAQ,
  `security.txt`), using the browser when the page is rendered by JavaScript.
- It extracts the scope and where to report, and installs the scope with
  `set_program_scope`; out-of-scope hosts are refused from then on.
- Hunting then runs as in `--program` mode. The scope is saved under
  `~/.baz/programs/selfhosted/<site>/` for the next or resumed scan.
- Baz never submits anything. Each report says where the program wants it sent.

### Scan modes and options

| Option | What it does |
|---|---|
| `-m quick` | Time-boxed, high-impact classes first; good for CI |
| `-m standard` | Routine, systematic testing |
| `-m deep` (default) | Everything: full recon, deep dives on every valuable feature, a 0-day agent for key products |
| `--scope-mode diff --diff-base origin/main` | Review only what a change set introduced or newly exposed |
| `--instruction "..."` / `--instruction-file` | Focus areas, credentials, rules — these outrank Baz's defaults |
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
uv run baz knowledge build         # download the disclosed-report / payload library
uv run baz knowledge enrich        # fetch full text for title-only reports (resumable)
uv run baz knowledge ingest        # load research notes from ~/.baz/knowledge/external/<class>/
uv run baz knowledge status        # what the library holds
uv run baz completions zsh         # shell completion (zsh, bash, fish)
```

---

## ✨ How a scan works

1. **Operator first.** The scan instruction and anything you type mid-scan
   (the TUI sends it as an operator instruction) outrank the defaults below.
2. **Standing agents, all scan long** — respawned on whatever is new:
   - **Recon** per apex domain: subfinder, crt.sh, dnsx, httpx, tlsx, naabu, Shodan/InternetDB, gau, waybackurls, katana, JavaScript and source-map mining, origin IPs behind the CDN.
   - **Hidden-surface hunter:** hidden parameters (Arjun, x8, JS-mined names), routes, API versions, admin and debug portals, wordlists built from the target plus Assetnote lists and kiterunner.
   - **Leak and dork hunter:** scoped search, code-search and Shodan dorks, GitHub and paste leaks, cloud buckets, archived `.env`/`.git` files.
   - **Account agent:** creates and confirms test accounts and saves each login session once for all agents.
   - **Independent reviewer:** re-checks every filed finding and suggests a severity.
3. **Deep dives.** As soon as an app is live, each valuable feature — identity,
   roles and sharing, money, import/export, uploads and renderers, integrations
   and webhooks, search and exports, admin tools — gets an agent that uses it
   like a real user in the browser, learns its requests from the proxy, then
   abuses them.
4. **Leads and specialists.** Lead-chasers follow anything odd. Access
   (403/WAF bypass), 1-day (version → CVE queue → vetted public PoC), 0-day
   (deep scans), takeover and class specialists join where the surface calls for
   them. Apps, contracts, extensions and firmware get their own agents from the
   first turn.
5. **File, then escalate.** Each finding is filed with live evidence, then
   pushed further — more users or tenants, read → write → delete, user → admin,
   chains with other findings — and its report updated to the final impact.
6. **Finish.** Chain review, a shared-memory write-up for future runs, then
   fresh-container re-verification of every finding.

Agents run at roughly 5 requests per second per host, back off on 429s and
never repeat a sweep. Processes an agent leaves running (servers, tunnels, long
scans) are stopped when it finishes unless it hands them on to others. If the
LLM account runs out of quota (for example a ChatGPT plan's usage window), agents
stop with a plain "quota reached" message and the reset time when the provider
gives one; resume the scan with `-r` afterwards.

### Agent toolkit

- **Caido proxy:** every request is captured. Agents search the whole history
  with HTTPQL (including response bodies, for reflections, secrets and leaked
  IDs) and replay captured requests with edits — method, query, headers, header
  removal, cookies, body or a raw request — keeping the original session. Filed
  findings also appear in Caido's Findings tab (its URL is in the TUI).
- **Sandbox Chromium:** Playwright tools plus DevTools, a tab per agent, and
  isolated identities for attacker/victim tests.
- **Sessions and accounts:** `test_accounts`, `read_mail` (IMAP codes and
  links), and `login_session`, which saves a login once (cookies, storage,
  tokens) and loads it into any agent's browser or scripts — no repeated
  logins, no lockouts.
- **Human takeover:** at a CAPTCHA, SMS or ID step the agent pauses and the TUI
  offers its live tab: **Ctrl+B** to open it, **Ctrl+G** to hand it back (with
  an optional note such as an SMS code).
- **Shell and Python** in a Kali image with 100+ tools: nuclei, sqlmap, dalfox,
  ffuf, kiterunner, jwt_tool, ysoserial/phpggc, interactsh, trufflehog,
  gitleaks, opengrep, jadx/apktool, Foundry/slither/echidna/medusa/halmos,
  impacket/netexec and more.
- **Public reach:** `cloudflared` gives a sandbox server a public URL when the
  target must fetch something you control (fake upstream API, redirect chain,
  external DTD); interactsh catches blind callbacks.
- **Search:** `dork_search` runs dorks with their operators intact (a search
  API key if set, otherwise keyless metasearch, then the Obscura headless
  browser); `web_search` handles research questions.
- **Intel:** `tech_detect`, a CVE queue with KEV, EPSS, nuclei templates and PoC
  links, and an offline, searchable library of 11,420 disclosed reports and
  research notes plus 1,024 payload sections.
- **Team memory:** shared notes, leads and facts across the agent team, and
  memory carried between runs.
- **Your own MCP servers** from `~/.baz/mcp-servers.json` (`--mcp-server`, `--mcp-exclude`).

---

## 📄 Reports and evidence

Each finding gets a folder under `baz_runs/<run>/vulnerabilities/<id>/` shaped
like a real submission:

- **The report** (`<id>.md`): a short title (80 characters at most), summary,
  steps to reproduce, impact, CVSS and remediation.
- **Screenshots** at a fixed width: terminal runs of the PoC, request/response
  pairs drawn from the proxy history, and browser screenshots taken live at the
  moment the bug showed — one per meaningful stage of the attack, with the right
  ones for the bug class (for example the 30x and `Location` for an open
  redirect).
- **`poc.py`** — byte-for-byte the script the screenshots ran, so a triager can
  re-run it.
- **Data Exposed:** when an exploit returns other people's data, the report
  shows the first 5 records as returned and states how many were seen, and one
  data file in the folder holds every record (CSV/JSONL, or the exploit's own
  export). Mask before any public disclosure.

- **Leaked files**, only when they are the impact: the `.zip`, backup, `.sql`
  dump, `.env` or document the target served.

Nothing else goes in: no raw request/response or payload text files (every
exchange is a request/response screenshot), no helper scripts or scan output.
Internal working files (timeline, notes, the report-table preview) stay in
`.state/`.

A run also produces:

- **Exports:** HackerOne and Immunefi markdown, `assets.zip`, SARIF, and PDF via the viewer.
- **Dependency CVEs** from lockfiles, with a reachability verdict.
- **`penetration_test_report.md`, `vulnerabilities.json`, `run.json`, `run_stats.md`**
  (steps by category, cost, prompt size and waste flags).

---

## 🧠 Skills (190)

Skills are markdown playbooks agents load on demand. Each gives concrete
sandbox commands, payloads and signals, real disclosed cases ("tells"), a proof
standard and triage reality: what programs accept and what they reject.

| Category | Covers |
|---|---|
| **Web & API vulnerabilities (66)** | XSS, CSP bypass, CSS injection, XS-Leaks, SQLi, NoSQLi, ORM leaks, SSTI, ESI/SSI, JNDI, XXE, RCE, argument injection, deserialization, prototype pollution, parameter pollution, SSRF, webhooks, unsafe API consumption, path traversal/LFI, uploads, import/export, server-side rendering, proxy path confusion, request smuggling, HTTP/2 desync, cache poisoning/deception, header injection, open redirect, CORS, CSRF, clickjacking, postMessage, dangling markup, HTML/email injection, IDOR, BFLA, API authz matrices, mass assignment, auth/JWT, OAuth, SAML, MFA, WebAuthn/passkeys, session management, account takeover, team/invitation flows, business logic, race conditions, rate limits, crypto and randomness, type juggling, Unicode/semantic confusion, information disclosure, subdomain takeover, DNS rebinding, LLM prompt injection, agentic systems |
| **Web3 (23)** | Audit workflow, reentrancy, access control and initialization, upgradeable proxies, signature replay, token integration, MEV/front-running/DoS, oracle manipulation, vault share accounting, AMM math, lending/liquidation, governance, staking/restaking, bridges, account abstraction, L2 rollups, Solana, Move (Sui/Aptos), CosmWasm/Cosmos, ZK circuits, off-chain dApp/wallet |
| **Protocols** | OAuth, SAML, GraphQL, gRPC, WebSocket |
| **Frameworks** | Next.js, Django, Rails, Laravel, Spring Boot, ASP.NET, FastAPI, Express, NestJS |
| **Technologies** | Firebase, Supabase, Auth0, Salesforce, WordPress, Grafana/Prometheus, CI/CD pipelines, Electron, browser extensions, exposed services, Active Directory, Microsoft on-prem, data platforms, LLM applications |
| **Cloud** | AWS, Azure, GCP, Kubernetes |
| **Reconnaissance** | Asset discovery and acquisition, internal corporate networks, OSINT, Shodan, JavaScript analysis, parameter discovery, hidden surface, search dorks and a 1,089-dork library, secret validation, origin and WAF, vhosts, infrastructure lifecycle |
| **Exploitation** | 1-day version hunting, 0-day hunting, PoC engineering, product exploits, blind/OOB, WAF and 403 bypass, deserialization gadgets, chaining, post-exploitation proof, reverse engineering |
| **Mobile & host** | Android apps (static and app-level attacks), desktop apps, sandbox and container escape, Linux/Windows privilege escalation, IoT firmware |
| **Analysis** | Creative hunting, disclosed patterns, finding review, severity calibration, counterevidence, fix verification |
| **Tooling and modes** | Exact usage for nuclei, ffuf, katana, httpx, naabu, nmap, sqlmap, opengrep and the browser; quick, standard, deep and diff scan modes |

**Proof rules built into every skill:**
- Use your own two accounts; never touch real users beyond a small sample that proves exposure.
- Prove RCE with one harmless command; show cloud role names, never use credentials.
- Prove scale by counting, not by bulk downloading.
- No denial of service, CAPTCHA-solving services or persistence.

The full list is in [`baz/skills/README.md`](baz/skills/README.md).

---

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
export SERPER_API_KEY="..."        # Google results for dork_search (or SERPAPI_API_KEY,
                                   # BRAVE_SEARCH_API_KEY, GOOGLE_CSE_API_KEY + GOOGLE_CSE_ID)

# Identities the agents sign up and log in with (codes are read over IMAP)
export BAZ_RESEARCH_EMAIL="you.research@gmail.com"     # first signup address, except on HackerOne programs
export BAZ_RESEARCH_EMAIL_APP_PASSWORD="..."           # Gmail app password (IMAP), never the account password
export BAZ_MAIL_USER="you@gmail.com"                   # second mailbox; your platform alias forwards here
export BAZ_MAIL_APP_PASSWORD="..."                     # its app password
export BAZ_GOOGLE_PLAY_EMAIL="you.research@gmail.com"  # Google Play account for Android app downloads
export BAZ_GOOGLE_PLAY_AAS_TOKEN="aas_et/..."          # its Play token (apkeep --oauth-token prints it)
```

Values set this way are saved to `~/.baz/cli-config.json` on the next run, so
they only need to be set once; you can also edit that file directly. Keys and
tokens reach the sandbox as environment variables and never appear in prompts,
notes or reports.

Any [LiteLLM provider](https://docs.litellm.ai/docs/providers) works, including
OpenRouter, Vercel AI Gateway, Anthropic, OpenAI, Vertex AI, Bedrock, Azure,
NVIDIA NIM and local models, as does a ChatGPT subscription via `baz auth login chatgpt`.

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
