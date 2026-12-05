# Baz — Agent Guide

Baz is an open-source autonomous AI pentesting tool. This file is for AI coding agents that want to **use** Baz (run security scans) or **contribute** to it.

## Using Baz from an agent

Install the agent skills for step-by-step workflows:

```bash
npx skills add krishnpatel0/baz
```

- `penetration-testing-with-baz` — run a headless pentest against code, URLs, domains, or IPs and read results
- `fix-security-vulnerabilities-with-baz` — remediate findings and re-run Baz to verify
- `ci-security-scanning-with-baz` — add PR scanning to CI/CD

Target-specific workflows built on the same engine:

- `application-security-testing` — whole-product AppSec review: pick the right test per asset, then rank the results
- `web-app-penetration-testing` — black-box pentest of a live web app or staging site
- `api-security-testing` — REST/GraphQL APIs and the OWASP API Security Top 10 (BOLA/IDOR, authz)
- `owasp-top-10-testing` — systematic OWASP Top 10 assessment with honest per-category coverage
- `find-security-vulnerabilities-in-code` — white-box review of a repo or working tree

**Running Baz:** fully local, bring your own LLM key, needs Docker.
  ```bash
  git clone https://github.com/krishnpatel0/baz.git && cd baz && uv sync   # install
  docker build -f containers/Dockerfile -t baz-sandbox:dev .               # sandbox image
  export BAZ_LLM="openrouter/z-ai/glm-5.3"        # any LiteLLM model id, or vercel_ai_gateway/zai/glm-5.3
  export LLM_API_KEY="<key>"
  export BAZ_DIR="$PWD"                           # the Baz folder
  cd <project to test>
  uv run --project "$BAZ_DIR" baz -n -t ./ --scan-mode quick --max-budget 10  # headless scan; always use -n
  ```
  - Run every `baz` command through uv: `uv run baz ...` inside the Baz folder, `uv run --project "$BAZ_DIR" baz ...` anywhere else. `uv sync` installs Baz into its project environment, not onto `PATH`.
  - Requires Docker running. Scans take minutes (`quick`) to hours (`deep`) — run in the background.
  - Exit codes (headless): `0` clean, `1` fatal error, `2` vulnerabilities found. A `0` only covers what was analyzed — check `run.json` (`status`, `llm_usage.cost` vs the budget) before calling a run clean.
  - Artifacts in `baz_runs/<run-name>/`: `penetration_test_report.md`, `vulnerabilities/*.md`, `vulnerabilities.json`, `findings.sarif` (SARIF 2.1.0), `run.json`.

- Tab completion: `source <(uv run --project "$BAZ_DIR" baz completions zsh)` (or `bash`), or `uv run --project "$BAZ_DIR" baz completions fish | source`.


- Only scan targets the user is authorized to test.

## Contributing to this repo

- Python 3.12+, managed with `uv`. Install dev deps: `make dev-install`.
- Lint/format/type-check/security, all in one: `make check-all` (ruff, mypy, bandit).
- Tests: `uv run pytest`.
- Run from source: `uv run baz --target <target>`.
- Layout: `baz/agents` (agent graph + prompts), `baz/tools` (proxy, browser, terminal, scanners), `baz/runtime` (Docker sandbox), `baz/report` (findings, SARIF), `baz/skills` (internal knowledge packs the pentest agents load — different from the consumer skills in `skills/`), `baz/interface` (CLI/TUI), `containers/` (sandbox image).
- Pre-commit hooks: `make pre-commit` (or `uv run pre-commit install`).
