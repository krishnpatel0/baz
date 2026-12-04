---
name: source-aware-sast
description: Practical source-aware SAST and AST playbook for opengrep, ast-grep, gitleaks, and trivy fs
---

# Source-Aware SAST Playbook

Use this skill for source-heavy analysis where static and structural signals should guide dynamic testing.

## Fast Start

Run tools from repo root and store outputs in a dedicated artifact directory:

```bash
mkdir -p /workspace/.source-aware
```

## Baseline Coverage Bundle (Recommended)

Run this baseline once per repository before deep narrowing:

```bash
ART=/workspace/.source-aware
mkdir -p "$ART"

opengrep scan --config /opt/opengrep-rules --taint-intrafile \
  --json --output "$ART/opengrep.json" .
# Build deterministic AST targets from opengrep scope (no hardcoded path guessing)
python3 - <<'PY'
import json
from pathlib import Path

art = Path("/workspace/.source-aware")
opengrep_json = art / "opengrep.json"
targets_file = art / "sg-targets.txt"

try:
    data = json.loads(opengrep_json.read_text(encoding="utf-8"))
except Exception:
    targets_file.write_text("", encoding="utf-8")
    raise

scanned = data.get("paths", {}).get("scanned") or []
if not scanned:
    scanned = sorted(
        {
            r.get("path")
            for r in data.get("results", [])
            if isinstance(r, dict) and isinstance(r.get("path"), str) and r.get("path")
        }
    )

bounded = scanned[:4000]
targets_file.write_text("".join(f"{p}\n" for p in bounded), encoding="utf-8")
print(f"sg-targets: {len(bounded)}")
PY
xargs -r -n 200 sg run --pattern '$F($$$ARGS)' --json=stream < "$ART/sg-targets.txt" \
  > "$ART/ast-grep.json" 2> "$ART/ast-grep.log" || true
gitleaks detect --source . --report-format json --report-path "$ART/gitleaks.json" || true   # includes git history when .git exists
trufflehog filesystem --no-update --json --no-verification . > "$ART/trufflehog.json" || true
[ -d .git ] && trufflehog git file://. --no-update --json --no-verification > "$ART/trufflehog-history.json" || true
# Keep trivy focused on vuln/misconfig (secrets already covered above) and increase timeout for large repos
trivy fs --scanners vuln,misconfig --timeout 30m --offline-scan \
  --format json --output "$ART/trivy-fs.json" . || true
```

## Opengrep First Pass

The baseline already ran the full bundled ruleset (`/opt/opengrep-rules`, one
directory per language plus `generic/secrets`). When it is slow or noisy, narrow
to the stack: `--config /opt/opengrep-rules/python --config /opt/opengrep-rules/generic/secrets`
(flags and result triage in the `opengrep` skill). If diff scope is active,
restrict to changed files first, then expand only when needed.

## AST-Grep Structural Mapping

The baseline's `$F($$$ARGS)` pass is a call inventory, not a finding list. Hunt
with targeted structural patterns instead (`-l` picks the language):

```bash
sg run -l python -p 'subprocess.$F($$$, shell=True, $$$)' .          # shell command built from input
sg run -l python -p '$C.execute($Q % $$$)' .                         # SQL by string formatting
sg run -l python -p '$C.execute(f"$$$")' .
sg run -l python -p 'pickle.loads($X)' . ; sg run -l python -p 'yaml.load($X)' .
sg run -l javascript -p '$E.innerHTML = $V' .                        # DOM sinks
sg run -l javascript -p 'child_process.exec($$$)' . ; sg run -l javascript -p 'exec(`$$$`)' .
sg run -l javascript -p '$DB.query(`$$$${$V}$$$`)' .                 # template-literal SQL
sg run -l java -p 'Runtime.getRuntime().exec($$$)' .
sg run -l go -p 'exec.Command("sh", "-c", $$$)' .
```

Then read the route layer for missing checks: list every handler
(`@app.route`, `router.get(`, `@GetMapping`, `Route::`), and diff the
decorators/middleware each one carries against its neighbours — the handler
without `@login_required` / `authorize` / ownership filter is the lead.

## Tree-Sitter Assisted Repo Mapping

Use tree-sitter CLI for syntax-aware parsing when grep-level mapping is noisy:

```bash
tree-sitter parse -q <file>
```

Use outputs to improve route/symbol/sink maps for subsequent targeted scans.

## Cross-Component Semantic Mapping

Pattern scanners find local sinks but often miss a security decision in one component followed by a different interpretation in another. For complex middleware, proxies, frameworks, and plugin systems:

1. Identify shared request/context fields and every writer/reader.
2. Order the readers and writers by lifecycle phase: parse, route, authenticate, rewrite, authorize, dispatch, render.
3. Mark fields whose semantic type changes (URL/path, MIME/handler, alias/package, external/internal route).
4. Trace normal, error, retry, subrequest, and internal-redirect paths separately.
5. Compare the representation checked by security code with the representation consumed by the final sink.

Load `semantic_confusion` when this graph reveals overloaded fields, multiple parsers, normalization steps, or protocol translation.

## Resolution and Namespace Risks

In repositories with developer tooling, plugins, templates, or package runners, inspect lookup order rather than only dependency versions:

- command runners that fall back from local binaries or `PATH` to a public registry
- scoped/private package names exposing unscoped binary or alias names
- plugin, template, module, and autoload search paths writable by a lower-privileged actor
- CI/composite actions and devcontainer/bootstrap scripts that transitively execute package commands
- missing local artifacts that silently activate a remote or broader fallback

Record candidate names and verify ownership/existence without claiming or publishing them. A namespace gap is reportable only when the target actually resolves or executes the attacker-contestable name under realistic conditions.

For npm/JavaScript, distinguish the package name from the executable name and
model the actual working directory, dependency tree, global bin directory,
cache, and registry configuration. `load_skill(["npx_confusion"])` when a bare
`npx`/`npm exec` command may fall back from a missing executable to a public
package. Trivy cannot detect this class because no installed package version
needs to be vulnerable.

Load `infrastructure_lifecycle` when source, images, firmware, or history contain abandoned domains, provider resources, package namespaces, update URLs, mail identities, telemetry, or control endpoints. Use targeted string/dataflow analysis when this is the research question; the full baseline scanner bundle is not required merely to trace one endpoint consumer.

## Secret and Supply Chain Coverage

The baseline's gitleaks/trufflehog passes cover the working tree and git
history; secrets deleted in a later commit are still live until rotated. Check a
found key with `reconnaissance/secret_validation` (read-only identity call),
never by using it. The baseline's `trivy fs` covers dependencies and
misconfiguration.

Known-CVE dependency findings are the one exception to the "report only after
dynamic validation" rule below: report each one with `create_dependency_report`
(not `create_vulnerability_report`), setting `advisory_cvss` from the published
advisory. `load_skill(["dependency_cve_scanning"])` for the full SCA workflow.

## JavaScript-Side Coverage

For frontends and Node services, layer these on top of the language-agnostic
passes above:

```bash
retire --path . --outputformat json --outputpath /workspace/.source-aware/retire.json || true
eslint --no-config-lookup --rule '{"no-eval":2,"no-implied-eval":2}' \
  -f json -o /workspace/.source-aware/eslint.json . || true
```

When you hit a minified bundle, run `js-beautify <file>` for a readable
view before grepping — and use `jshint --reporter=unix <file>` as a
lighter syntax/anti-pattern check when ESLint is over-eager. Mine built
bundles for endpoints and sinks with `reconnaissance/javascript_analysis`.

## Converting Static Signals Into Exploits

When source contains model-provider SDKs, prompt templates, retrieval/vector stores, tool/function calling, model loading, training/feedback pipelines, or token/agent-loop accounting, load `llm_applications`. Use its OWASP 2026 LLM01-LLM10 map to trace data provenance, model output, retrieval authorization, tool authority, and resource multipliers rather than treating the provider call as the sink.

1. Rank candidates by impact and exploitability.
2. Trace source-to-sink flow for top candidates.
3. Build dynamic PoCs that reproduce the suspected issue.
4. Report only after dynamic validation succeeds.

## Anti-Patterns

- Do not treat scanner output as final truth.
- Do not spend full cycles on low-signal pattern matches.
- Do not report source-only findings without validation evidence.

## Triage reality

- Static findings are accepted when they include: the source→sink path with file:line, why the input is attacker-controlled, why no sanitiser/guard applies, and — on a live target — a request that triggers it.
- Pattern-only hits ("uses `eval`", "MD5 used") without a reachable attacker path are rejected; in white-box engagements report them as hardening, separately.

