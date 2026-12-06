"""Self-measurement of a finished run: where the steps and the tokens went.

Every tool call of every agent is put in one of five buckets:

- ``target``: a request that reached the target (shell network tools, the
  browser, the proxy's repeater, evidence capture);
- ``passive_recon``: third-party sources (certificate logs, archives, search
  engines, code search, the disclosed-report library);
- ``analysis``: local work on what was already collected (grep, jq, reading
  files and notes, threat model, coverage reads);
- ``paperwork``: recording state (notes, todos, coverage rows, surfaces,
  reports, tiers, leads);
- ``coordination``: spawning, messaging, waiting, finishing, loading skills.

Cost is steps x context: each model call resends the whole prompt, so an agent
that needs 90 steps at 95k tokens of context costs 8.5M input tokens whatever
it did. The report shows per agent the steps, the average context, the share
served from the prompt cache, and the fixed overhead every call pays (system
prompt plus tool schemas, measured as the first call's input).

Flags name what to look at: agents that never touched the target, the same
call repeated, long error streaks, paperwork crowding out testing.

Written to ``run_stats.json`` and ``run_stats.md`` in the run directory when a
scan ends, and on demand with ``python -m baz.report.run_stats <run_dir>``.
"""

from __future__ import annotations

import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from baz.core.paths import runtime_state_dir


CATEGORIES = ("target", "passive_recon", "analysis", "paperwork", "coordination")

_TARGET_TOOLS = {
    "repeat_request",
    "capture_evidence",
    "devtools",
    "agent_browser",
}
_PASSIVE_TOOLS = {
    "web_search",
    "web_get_contents",
    "search_disclosed_reports",
    "get_disclosed_report",
    "search_payload_reference",
    "cve_queue",
}
_ANALYSIS_TOOLS = {
    "think",
    "list_notes",
    "get_note",
    "list_todos",
    "get_threat_model",
    "list_coverage",
    "list_surfaces",
    "coverage_matrix",
    "list_reports",
    "get_report",
    "list_requests",
    "view_request",
    "list_sitemap",
    "view_sitemap_entry",
    "tech_detect",
    "view_image",
    "read_mail",
    "memory",
}
_PAPERWORK_TOOLS = {
    "create_note",
    "update_note",
    "delete_note",
    "create_todo",
    "update_todo",
    "mark_todo_done",
    "mark_todo_pending",
    "delete_todo",
    "save_threat_model",
    "amend_threat_model",
    "record_coverage",
    "update_coverage",
    "record_surface",
    "set_host_tier",
    "set_program_scope",
    "update_lead",
    "create_vulnerability_report",
    "update_vulnerability_report",
    "delete_vulnerability_report",
    "create_dependency_report",
    "test_accounts",
    "scope_rules",
    "apply_patch",
}
_COORDINATION_TOOLS = {
    "create_agent",
    "send_message_to_agent",
    "wait_for_agents",
    "view_agent_graph",
    "stop_agent",
    "agent_finish",
    "finish_scan",
    "load_skill",
    "wait_for_user",
    "list_mcps",
    "search_mcp_tools",
    "get_mcp_tool_schema",
    "describe_mcp",
}

# Third-party sources: a shell command naming one of these is passive recon.
_PASSIVE_MARKERS = re.compile(
    r"crt\.sh|web\.archive\.org|archive\.org/wayback|otx\.alienvault|urlscan\.io|"
    r"api\.github\.com|github\.com/search|sourcegraph\.com|grep\.app|postman\.com|"
    r"hackertarget\.com|virustotal\.com|shodan|censys|commoncrawl|securitytrails|"
    r"\bsubfinder\b|\bgau\b|\bwaybackurls\b|\bamass\b|\bassetfinder\b|\bchaos\b|"
    r"\btrufflehog\b|\bgitleaks\b|\bapkeep\b|\bwhois\b|\bwaymore\b|\bvulnx\b|"
    r"nomi-sec|trickest/cve|exploit-?db|wordlists\.assetnote|\bpoc_sources\b|\bpoc_fetch\b|"
    r"\bfresh\b|\bcves\b|\bkev\b|\bidb\b|\bsh_(count|search|host)\b"
)
# Tools that send requests to whatever host they are given.
_TARGET_MARKERS = re.compile(
    r"\b(curl|wget|httpx|nuclei|ffuf|feroxbuster|gobuster|dirsearch|sqlmap|dalfox|"
    r"naabu|nmap|masscan|katana|hakrawler|gospider|arjun|x8|wpscan|tlsx|dnsx|"
    r"interactsh-client|nikto|commix|ghauri|jwt_tool|kiterunner|kr|testssl|"
    r"subzy|nc|ncat|openssl\s+s_client|playwright|agent-browser|getJS|subjs|cewler|"
    r"shortscan|xnLinkFinder|sourcemapper|hurl|clairvoyance|alterx|gowitness|smuggler)\b|"
    r"requests\.(get|post|put|delete|patch)|httpx\.(get|post|Client|AsyncClient)|"
    r"aiohttp|urllib\.request"
)
_ERROR_OUTPUT = re.compile(
    r"Process exited with code [1-9]|^\s*\{?\s*\"?error\"?\s*[:=]|Traceback \(most recent|"
    r"command not found|No such file or directory|Connection refused|timed out",
    re.IGNORECASE | re.MULTILINE,
)


def categorize(name: str, arguments: str = "") -> str:  # noqa: PLR0911 - one return per bucket
    """Bucket one tool call."""
    if name.startswith("browser_") or name in _TARGET_TOOLS:
        return "target"
    if name in _PASSIVE_TOOLS:
        return "passive_recon"
    if name in _PAPERWORK_TOOLS:
        return "paperwork"
    if name in _COORDINATION_TOOLS or name.endswith("_mcp") or name == "call_mcp":
        return "coordination"
    if name in _ANALYSIS_TOOLS:
        return "analysis"
    if name in {"exec_command", "write_stdin"}:
        command = _command_of(arguments)
        if _PASSIVE_MARKERS.search(command):
            return "passive_recon"
        if _TARGET_MARKERS.search(command):
            return "target"
        return "analysis"
    return "analysis"


def _command_of(arguments: str) -> str:
    try:
        parsed = json.loads(arguments or "{}")
    except (TypeError, ValueError):
        return str(arguments or "")
    if isinstance(parsed, dict):
        return str(parsed.get("cmd") or parsed.get("chars") or parsed.get("command") or "")
    return ""


def _output_text(item: dict[str, Any]) -> str:
    output = item.get("output")
    if isinstance(output, str):
        return output
    if isinstance(output, list):
        return " ".join(str(part.get("text", "")) for part in output if isinstance(part, dict))
    return str(output or "")


def _read_sessions(db_path: Path) -> dict[str, list[dict[str, Any]]]:
    """Every session's items in order, read-only."""
    sessions: dict[str, list[dict[str, Any]]] = {}
    if not db_path.exists():
        return sessions
    conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT session_id, message_data FROM agent_messages ORDER BY id"
        ).fetchall()
    finally:
        conn.close()
    for session_id, raw in rows:
        try:
            item = json.loads(raw)
        except (TypeError, ValueError):
            continue
        if isinstance(item, dict):
            sessions.setdefault(str(session_id), []).append(item)
    return sessions


def _agent_steps(items: list[dict[str, Any]]) -> dict[str, Any]:
    calls: list[tuple[str, str, str]] = []  # (call_id, name, arguments)
    outputs: dict[str, str] = {}
    for item in items:
        kind = item.get("type")
        if kind == "function_call":
            calls.append(
                (
                    str(item.get("call_id") or ""),
                    str(item.get("name") or ""),
                    str(item.get("arguments") or ""),
                )
            )
        elif kind == "function_call_output":
            outputs[str(item.get("call_id") or "")] = _output_text(item)

    by_category: Counter[str] = Counter()
    by_tool: Counter[str] = Counter()
    repeats: Counter[tuple[str, str]] = Counter()
    errors = 0
    streak = longest_streak = 0
    for call_id, name, arguments in calls:
        by_category[categorize(name, arguments)] += 1
        by_tool[name] += 1
        repeats[(name, arguments)] += 1
        failed = bool(_ERROR_OUTPUT.search(outputs.get(call_id, "")[:4000]))
        errors += failed
        streak = streak + 1 if failed else 0
        longest_streak = max(longest_streak, streak)

    repeated = [
        {"tool": name, "arguments": arguments[:160], "times": n}
        for (name, arguments), n in repeats.most_common()
        if n >= 3
    ][:5]
    return {
        "steps": len(calls),
        "by_category": {c: by_category.get(c, 0) for c in CATEGORIES},
        "top_tools": dict(by_tool.most_common(8)),
        "errors": errors,
        "longest_error_streak": longest_streak,
        "repeated_calls": repeated,
    }


def _usage_by_agent(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    usage: dict[str, dict[str, Any]] = {}
    for entry in (run.get("llm_usage") or {}).get("agents") or []:
        if not isinstance(entry, dict):
            continue
        agent_id = str(entry.get("agent_id") or "")
        requests = int(entry.get("requests") or 0)
        input_tokens = int(entry.get("input_tokens") or 0)
        details = entry.get("input_tokens_details") or []
        cached = sum(int(d.get("cached_tokens") or 0) for d in details if isinstance(d, dict))
        per_call = [
            int(e.get("input_tokens") or 0)
            for e in entry.get("request_usage_entries") or []
            if isinstance(e, dict)
        ]
        usage[agent_id] = {
            "name": entry.get("agent_name"),
            "model": entry.get("model"),
            "requests": requests,
            "input_tokens": input_tokens,
            "output_tokens": int(entry.get("output_tokens") or 0),
            "cached_tokens": cached,
            "avg_context": round(input_tokens / requests) if requests else 0,
            "first_call_input": per_call[0] if per_call else 0,
            "last_call_input": per_call[-1] if per_call else 0,
            "cost": float(entry.get("cost") or 0.0),
        }
    return usage


def _flags(agent: dict[str, Any]) -> list[str]:
    flags: list[str] = []
    steps = agent["steps"]
    cats = agent["by_category"]
    if agent.get("role") == "root" or steps == 0:
        return flags
    if steps >= 25 and cats["target"] == 0 and cats["passive_recon"] < steps // 2:
        flags.append(f"{steps} steps and none reached the target")
    if steps >= 20 and cats["paperwork"] > steps * 0.4:
        flags.append(f"paperwork is {cats['paperwork']}/{steps} steps")
    if agent["longest_error_streak"] >= 5:
        flags.append(f"{agent['longest_error_streak']} failing calls in a row")
    flags.extend(
        f"{rep['tool']} repeated {rep['times']}x with identical arguments"
        for rep in agent["repeated_calls"]
        if rep["times"] >= 4
    )
    tokens = agent.get("input_tokens") or 0
    if tokens >= 5_000_000:
        flags.append(f"{tokens / 1e6:.1f}M input tokens")
    return flags


_PROMPT_SIZE = re.compile(
    r"Prompt size for '(?P<name>.+?)': system=(?P<system>\d+) tools=(?P<tools>\d+) "
    r"count=(?P<count>\d+) largest=(?P<largest>\S*)"
)
CHARS_PER_TOKEN = 4


def _scan_log(run_dir: Path) -> tuple[int, dict[str, dict[str, Any]]]:
    """Rate-limit lines and each agent's logged prompt size (last build wins)."""
    log = run_dir / "baz.log"
    rate_limits = 0
    sizes: dict[str, dict[str, Any]] = {}
    if not log.exists():
        return rate_limits, sizes
    with log.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "RateLimitError" in line or " 429 " in line or "status 429" in line:
                rate_limits += 1
            elif "Prompt size for" in line:
                match = _PROMPT_SIZE.search(line)
                if match:
                    largest = {}
                    for part in match["largest"].split(","):
                        tool, _, size = part.partition("=")
                        if tool and size.isdigit():
                            largest[tool] = int(size)
                    sizes[match["name"]] = {
                        "system_chars": int(match["system"]),
                        "tool_chars": int(match["tools"]),
                        "tool_count": int(match["count"]),
                        "largest_tools": largest,
                    }
    return rate_limits, sizes


def _prompt_parts(sizes: dict[str, dict[str, Any]], agents: list[dict[str, Any]]) -> dict[str, Any]:
    """Average system prompt and tool schema size per call, weighted by each agent's calls."""
    weighted_system = weighted_tools = calls = 0
    largest: dict[str, int] = {}
    for agent in agents:
        size = sizes.get(agent["name"])
        if not size:
            continue
        agent["prompt_chars"] = {"system": size["system_chars"], "tools": size["tool_chars"]}
        n = agent["requests"] or 1
        weighted_system += size["system_chars"] * n
        weighted_tools += size["tool_chars"] * n
        calls += n
        for tool, chars in size["largest_tools"].items():
            largest[tool] = max(largest.get(tool, 0), chars)
    if not calls:
        return {}
    return {
        "system_tokens_per_call": round(weighted_system / calls / CHARS_PER_TOKEN),
        "tool_tokens_per_call": round(weighted_tools / calls / CHARS_PER_TOKEN),
        "largest_tools_tokens": {
            t: round(c / CHARS_PER_TOKEN)
            for t, c in sorted(largest.items(), key=lambda x: -x[1])[:6]
        },
    }


def build(run_dir: Path) -> dict[str, Any]:
    """Measure a run from its state files."""
    run_dir = Path(run_dir)
    state = runtime_state_dir(run_dir)
    try:
        run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        run = {}
    try:
        graph = json.loads((state / "agents.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        graph = {}
    names: dict[str, str] = graph.get("names") or {}
    parents: dict[str, str | None] = graph.get("parent_of") or {}
    statuses: dict[str, str] = graph.get("statuses") or {}

    sessions = _read_sessions(state / "agents.db")
    rate_limits, prompt_sizes = _scan_log(run_dir)
    usage = _usage_by_agent(run)

    agents: list[dict[str, Any]] = []
    for agent_id in dict.fromkeys([*names, *sessions, *usage]):
        if agent_id.startswith(("dedupe", "review-", "verify")):
            continue
        steps = _agent_steps(sessions.get(agent_id, []))
        use = usage.get(agent_id, {})
        agent = {
            "id": agent_id,
            "name": names.get(agent_id) or use.get("name") or agent_id,
            "role": "root" if agent_id in parents and parents.get(agent_id) is None else "child",
            "status": statuses.get(agent_id, ""),
            **steps,
            "requests": use.get("requests", 0),
            "input_tokens": use.get("input_tokens", 0),
            "output_tokens": use.get("output_tokens", 0),
            "cached_share": round(use["cached_tokens"] / use["input_tokens"], 3)
            if use.get("input_tokens")
            else 0.0,
            "avg_context": use.get("avg_context", 0),
            "fixed_overhead": use.get("first_call_input", 0),
            "cost": use.get("cost", 0.0),
        }
        agent["flags"] = _flags(agent)
        agents.append(agent)
    agents.sort(key=lambda a: a["input_tokens"], reverse=True)

    side = {
        agent_id: use
        for agent_id, use in usage.items()
        if agent_id.startswith(("dedupe", "review-", "verify"))
    }
    totals_cat: Counter[str] = Counter()
    for agent in agents:
        totals_cat.update(agent["by_category"])
    total_steps = sum(a["steps"] for a in agents)
    total_input = sum(a["input_tokens"] for a in agents) + sum(
        u["input_tokens"] for u in side.values()
    )
    overheads = [a["fixed_overhead"] for a in agents if a["fixed_overhead"]]
    requests = sum(a["requests"] for a in agents)
    totals = {
        "agents": len(agents),
        "steps": total_steps,
        "by_category": {c: totals_cat.get(c, 0) for c in CATEGORIES},
        "target_share": round(totals_cat.get("target", 0) / total_steps, 3) if total_steps else 0.0,
        "requests": requests,
        "input_tokens": total_input,
        "output_tokens": sum(a["output_tokens"] for a in agents)
        + sum(u["output_tokens"] for u in side.values()),
        "cached_share": round(
            sum(a["cached_share"] * a["input_tokens"] for a in agents)
            / max(1, sum(a["input_tokens"] for a in agents)),
            3,
        ),
        "avg_fixed_overhead": round(sum(overheads) / len(overheads)) if overheads else 0,
        "fixed_overhead_tokens": sum(a["fixed_overhead"] * a["requests"] for a in agents),
        "side_calls": {
            k: {"requests": v["requests"], "input_tokens": v["input_tokens"]}
            for k, v in side.items()
        },
        "cost": round(sum(a["cost"] for a in agents) + sum(u["cost"] for u in side.values()), 4),
        "rate_limit_lines": rate_limits,
        "prompt_parts": _prompt_parts(prompt_sizes, agents),
        "findings": len(run.get("vulnerabilities") or []) or _count_findings(run_dir),
    }
    return {
        "run": run.get("run_name") or run_dir.name,
        "status": run.get("status"),
        "totals": totals,
        "agents": agents,
    }


def _count_findings(run_dir: Path) -> int:
    path = run_dir / "vulnerabilities.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    return len(data) if isinstance(data, list) else 0


def _m(tokens: int) -> str:
    if tokens >= 1_000_000:
        return f"{tokens / 1e6:.1f}M"
    if tokens >= 1000:
        return f"{tokens / 1000:.0f}k"
    return str(tokens)


def render_markdown(stats: dict[str, Any]) -> str:
    t = stats["totals"]
    cats = t["by_category"]
    lines = [
        f"# Run stats: {stats['run']}",
        "",
        f"{t['agents']} agents, {t['steps']} tool steps, {t['requests']} model calls, "
        f"{_m(t['input_tokens'])} input tokens ({t['cached_share']:.0%} from cache), "
        f"{t['findings']} findings.",
        "",
        "| Where the steps went | Steps | Share |",
        "|---|---|---|",
    ]
    for c in CATEGORIES:
        share = cats[c] / t["steps"] if t["steps"] else 0
        lines.append(f"| {c.replace('_', ' ')} | {cats[c]} | {share:.0%} |")
    overhead_share = t["fixed_overhead_tokens"] / t["input_tokens"] if t["input_tokens"] else 0
    lines += [
        "",
        f"Cost = steps x context. Fixed overhead per call (system prompt + tool schemas + task): "
        f"~{_m(t['avg_fixed_overhead'])} tokens; over every call that is "
        f"{_m(t['fixed_overhead_tokens'])} ({overhead_share:.0%} of all input).",
    ]
    parts = t.get("prompt_parts") or {}
    if parts:
        tools = ", ".join(f"{k} ~{_m(v)}" for k, v in parts["largest_tools_tokens"].items())
        lines.append(
            f"Of that floor: system prompt ~{_m(parts['system_tokens_per_call'])}, tool schemas "
            f"~{_m(parts['tool_tokens_per_call'])} (largest: {tools}), the rest is the task and "
            "the sandbox tools."
        )
    if t["rate_limit_lines"]:
        lines.append(f"Rate-limit errors in the log: {t['rate_limit_lines']}.")
    if t["side_calls"]:
        side = ", ".join(f"{k} {v['requests']} calls" for k, v in t["side_calls"].items())
        lines.append(f"Side calls: {side}.")
    lines += [
        "",
        "| Agent | Status | Steps | target / recon / analysis / paperwork / coord | Calls "
        "| Avg context | Input | Cached |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for a in stats["agents"]:
        c = a["by_category"]
        split = " / ".join(str(c[k]) for k in CATEGORIES)
        lines.append(
            f"| {a['name']} | {a['status']} | {a['steps']} | {split} | {a['requests']} | "
            f"{_m(a['avg_context'])} | {_m(a['input_tokens'])} | {a['cached_share']:.0%} |"
        )
    flagged = [a for a in stats["agents"] if a["flags"]]
    if flagged:
        lines += ["", "## Look at", ""]
        for a in flagged:
            lines.append(f"- **{a['name']}**: " + "; ".join(a["flags"]))
    return "\n".join(lines) + "\n"


def write(run_dir: Path) -> dict[str, Any]:
    stats = build(run_dir)
    run_dir = Path(run_dir)
    (run_dir / "run_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    (run_dir / "run_stats.md").write_text(render_markdown(stats), encoding="utf-8")
    return stats


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print("usage: python -m baz.report.run_stats <run_dir>")  # noqa: T201 - CLI output
        return 2
    stats = write(Path(args[0]))
    print(render_markdown(stats))  # noqa: T201 - CLI output
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
