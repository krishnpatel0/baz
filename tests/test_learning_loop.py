"""Run stats, shared memory with campaigns, and cold review of findings."""

from __future__ import annotations

import json
import logging
import sqlite3
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from baz.agents.factory import build_baz_agent
from baz.evidence import review
from baz.memory import store
from baz.report import run_stats
from baz.report.state import ReportState, get_global_report_state, set_global_report_state
from baz.report.writer import _review_text
from baz.tools.memory import tools as memory_tools


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


# --- run stats ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "args", "category"),
    [
        ("browser_navigate", {}, "target"),
        ("exec_command", {"cmd": "cd /workspace && curl -s https://app.example.com/api"}, "target"),
        (
            "exec_command",
            {"cmd": "curl -s 'https://crt.sh/?q=%25.example.com&output=json'"},
            "passive_recon",
        ),
        ("exec_command", {"cmd": "subfinder -d example.com -silent"}, "passive_recon"),
        ("exec_command", {"cmd": "cat /workspace/recon/a.txt | grep api | sort -u"}, "analysis"),
        ("web_search", {}, "passive_recon"),
        ("create_note", {}, "paperwork"),
        ("record_surface", {}, "paperwork"),
        ("create_agent", {}, "coordination"),
        ("list_notes", {}, "analysis"),
    ],
)
def test_categorize(name: str, args: dict[str, Any], category: str) -> None:
    assert run_stats.categorize(name, json.dumps(args)) == category


def _call(call_id: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "function_call",
        "call_id": call_id,
        "name": name,
        "arguments": json.dumps(args),
    }


def _output(call_id: str, text: str) -> dict[str, Any]:
    return {"type": "function_call_output", "call_id": call_id, "output": text}


def _fake_run(run_dir: Path) -> None:
    state = run_dir / ".state"
    state.mkdir(parents=True)
    conn = sqlite3.connect(state / "agents.db")
    conn.execute(
        "CREATE TABLE agent_messages "
        "(id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, message_data TEXT)"
    )
    items: list[tuple[str, dict[str, Any]]] = [
        ("root", _call("r1", "create_agent", {})),
        ("root", _output("r1", "ok")),
        ("root", _call("r2", "wait_for_agents", {})),
    ]
    # A child that loops on a failing command and never reaches the target.
    for i in range(30):
        items.append(("kid", _call(f"k{i}", "exec_command", {"cmd": "cat /workspace/x.txt"})))
        items.append(
            ("kid", _output(f"k{i}", "Process exited with code 1\nNo such file or directory"))
        )
    for session, item in items:
        conn.execute(
            "INSERT INTO agent_messages (session_id, message_data) VALUES (?, ?)",
            (session, json.dumps(item)),
        )
    conn.commit()
    conn.close()
    (state / "agents.json").write_text(
        json.dumps(
            {
                "names": {"root": "Root Agent", "kid": "Recon Agent"},
                "parent_of": {"root": None, "kid": "root"},
                "statuses": {"root": "completed", "kid": "completed"},
            }
        ),
        encoding="utf-8",
    )
    usage = {
        "agents": [
            {
                "agent_id": "root",
                "agent_name": "Root Agent",
                "requests": 3,
                "input_tokens": 300_000,
                "output_tokens": 300,
                "input_tokens_details": [{"cached_tokens": 270_000}],
                "request_usage_entries": [{"input_tokens": 90_000}] * 3,
            },
            {
                "agent_id": "kid",
                "agent_name": "Recon Agent",
                "requests": 30,
                "input_tokens": 3_000_000,
                "output_tokens": 3000,
                "input_tokens_details": [{"cached_tokens": 2_800_000}],
                "request_usage_entries": [{"input_tokens": 80_000}] * 30,
            },
            {
                "agent_id": "review-triager",
                "agent_name": "review-triager",
                "requests": 1,
                "input_tokens": 5000,
                "output_tokens": 100,
            },
        ]
    }
    (run_dir / "run.json").write_text(
        json.dumps({"run_name": "demo", "status": "completed", "llm_usage": usage}),
        encoding="utf-8",
    )
    (run_dir / "baz.log").write_text(
        "x Prompt size for 'Recon Agent': system=120000 tools=100000 count=70 "
        "largest=create_vulnerability_report=27000,record_coverage=3000\n"
        "y litellm.RateLimitError: 429\n",
        encoding="utf-8",
    )


def test_run_stats_measures_steps_tokens_and_flags(tmp_path: Path) -> None:
    run_dir = tmp_path / "demo"
    _fake_run(run_dir)
    stats = run_stats.write(run_dir)

    totals = stats["totals"]
    assert totals["steps"] == 32
    assert totals["by_category"]["analysis"] == 30
    assert totals["by_category"]["coordination"] == 2
    assert totals["rate_limit_lines"] == 1
    assert totals["side_calls"]["review-triager"]["requests"] == 1
    assert totals["input_tokens"] == 3_305_000
    assert totals["prompt_parts"]["system_tokens_per_call"] == 30_000
    assert totals["prompt_parts"]["largest_tools_tokens"]["create_vulnerability_report"] == 6750

    kid = next(a for a in stats["agents"] if a["id"] == "kid")
    assert kid["longest_error_streak"] == 30
    assert kid["avg_context"] == 100_000
    assert any("none reached the target" in f for f in kid["flags"])
    assert any("failing calls in a row" in f for f in kid["flags"])
    assert any("repeated 30x" in f for f in kid["flags"])
    root = next(a for a in stats["agents"] if a["id"] == "root")
    assert root["role"] == "root"
    assert root["flags"] == []

    md = (run_dir / "run_stats.md").read_text(encoding="utf-8")
    assert "Where the steps went" in md
    assert "## Look at" in md
    assert json.loads((run_dir / "run_stats.json").read_text(encoding="utf-8"))["run"] == "demo"


def test_run_stats_on_empty_dir(tmp_path: Path) -> None:
    stats = run_stats.build(tmp_path)
    assert stats["totals"]["steps"] == 0
    assert "0 tool steps" in run_stats.render_markdown(stats)


def test_agent_build_logs_prompt_size(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="baz.agents.factory"):
        agent = build_baz_agent(name="Sizer", is_root=True)
    assert any(getattr(t, "name", "") == "memory" for t in agent.tools)
    line = next(
        r.getMessage() for r in caplog.records if "Prompt size for 'Sizer'" in r.getMessage()
    )
    match = run_stats._PROMPT_SIZE.search(line)
    assert match is not None
    assert int(match["system"]) > 10_000
    assert "create_vulnerability_report=" in match["largest"]


# --- shared memory -----------------------------------------------------------------------


@pytest.fixture
def mem(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.setenv("BAZ_MEMORY_DIR", str(tmp_path / "memory"))
    monkeypatch.chdir(tmp_path)
    previous = get_global_report_state()
    state = ReportState(run_name="mem-run")
    set_global_report_state(state)
    try:
        yield state
    finally:
        set_global_report_state(previous)


def _file_exists(present: set[str]) -> Any:
    async def fake(command: str, **_: Any) -> str:
        return "present" if any(p in command for p in present) else ""

    return fake


async def _mem(args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    tool = memory_tools.memory
    ctx = ToolContext(
        context=context, tool_name=tool.name, tool_call_id="t", tool_arguments=json.dumps(args)
    )
    result: dict[str, Any] = json.loads(await tool.on_invoke_tool(ctx, json.dumps(args)))
    return result


SHOP = {"scan_targets": ["https://app.shop.com"], "agent_id": "a1"}
BANK = {"program": {"platform": "hackerone", "handle": "bank"}, "agent_id": "a2"}

PATTERN = {
    "action": "remember",
    "kind": "pattern",
    "title": "Org member list readable by any user via numeric org id",
    "bug_class": "idor",
    "signature": "REST API with /api/v*/orgs/{id}/members and sequential org ids",
    "test": "GET /api/v1/orgs/{other_org_id}/members with attacker session; "
    "positive = 200 with members",
    "control": "own org returns 200, unauthenticated returns 401",
    "dies_when": "foreign org id returns 403 or 404",
    "text": "fetched with https://svc:NotARealPass123@internal.example.com/api",
}


@pytest.mark.asyncio
@pytest.mark.usefixtures("mem")
async def test_pattern_needs_a_filed_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(memory_tools, "sandbox_exec", _file_exists({"/workspace/proof.txt"}))
    refused = await _mem({**PATTERN, "evidence": ["file:/workspace/proof.txt"]}, SHOP)
    assert refused["stored"] is False
    assert any("filed finding" in p for p in refused["rejected"])

    refused = await _mem({**PATTERN, "evidence": ["report:vuln-9999"]}, SHOP)
    assert refused["stored"] is False

    missing = await _mem({**PATTERN, "dies_when": "", "evidence": ["report:x"]}, SHOP)
    assert "dies_when" in missing["error"]


@pytest.mark.asyncio
async def test_rejected_finding_cannot_back_a_pattern(mem: ReportState) -> None:
    report_id = mem.add_vulnerability_report(title="IDOR", severity="high")
    mem.vulnerability_reports[-1]["review_status"] = "rejected"
    out = await _mem({**PATTERN, "evidence": [f"report:{report_id}"]}, SHOP)
    assert out["stored"] is False
    assert any("rejected" in p for p in out["rejected"])


@pytest.mark.asyncio
async def test_campaign_lifecycle(mem: ReportState, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        memory_tools, "sandbox_exec", _file_exists({"/workspace/miss.txt", "/workspace/fixed.txt"})
    )
    report_id = mem.add_vulnerability_report(title="IDOR", severity="high")

    stored = await _mem({**PATTERN, "evidence": [f"report:{report_id}"]}, SHOP)
    assert stored["stored"] is True and stored["new"] is True
    pattern_id = stored["id"]
    saved = store.get(pattern_id)
    assert saved is not None
    assert "NotARealPass123" not in saved["text"]
    assert saved["origin"]["target"] == "shop.com"

    # The same signature again on the same target is not a second entry.
    again = await _mem({**PATTERN, "evidence": [f"report:{report_id}"]}, SHOP)
    assert again["new"] is False and again["id"] == pattern_id

    # Another program recalls it as untested, then confirms it there.
    recalled = await _mem({"action": "recall", "kind": "pattern"}, BANK)
    assert recalled["target"] == "hackerone-bank"
    assert recalled["entries"][0]["here"] == "not tested here yet"
    assert recalled["entries"][0]["hit_rate"] == "found on 1 of 1 targets tested"

    bank_report = mem.add_vulnerability_report(title="IDOR on bank", severity="high")
    confirmed = await _mem(
        {"action": "confirm", "entry_id": pattern_id, "evidence": [f"report:{bank_report}"]}, BANK
    )
    assert confirmed["updated"] is True
    assert confirmed["hit_rate"] == "found on 2 of 2 targets tested"

    third = {"scan_targets": ["https://www.other.io"]}
    no_reason = await _mem({"action": "miss", "entry_id": pattern_id}, third)
    assert "error" in no_reason
    missed = await _mem(
        {
            "action": "miss",
            "entry_id": pattern_id,
            "reason": "403 for foreign org",
            "evidence": ["file:/workspace/miss.txt"],
        },
        third,
    )
    assert missed["hit_rate"] == "found on 2 of 3 targets tested"

    killed = await _mem({"action": "kill", "entry_id": pattern_id, "reason": "patched"}, third)
    assert killed["updated"] is False
    killed = await _mem(
        {
            "action": "kill",
            "entry_id": pattern_id,
            "reason": "patched",
            "evidence": ["file:/workspace/fixed.txt"],
        },
        third,
    )
    assert killed["status"] == "dead"
    assert (await _mem({"action": "recall"}, BANK))["count"] == 0
    assert (await _mem({"action": "recall", "include_dead": True}, BANK))["count"] == 1


@pytest.mark.asyncio
@pytest.mark.usefixtures("mem")
async def test_facts_stay_with_their_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(memory_tools, "sandbox_exec", _file_exists({"/workspace/waf.txt"}))
    fact = {
        "action": "remember",
        "kind": "fact",
        "title": "Cloudflare WAF passes <details open ontoggle>",
        "bug_class": "waf",
        "signature": "Cloudflare in front of app.shop.com",
        "test": "send the payload in q=",
        "control": "<script> is blocked with 403",
        "dies_when": "ontoggle payload gets 403",
    }
    bad_path = await _mem({**fact, "evidence": ["file:/etc/passwd"]}, SHOP)
    assert bad_path["stored"] is False
    ok = await _mem({**fact, "evidence": ["file:/workspace/waf.txt"]}, SHOP)
    assert ok["stored"] is True
    assert (await _mem({"action": "recall", "kind": "fact"}, SHOP))["count"] == 1
    assert (await _mem({"action": "recall", "kind": "fact"}, BANK))["count"] == 0
    assert "1 facts about this target" in store.note_for_task("shop.com")


@pytest.mark.usefixtures("mem")
def test_memory_note_for_task() -> None:
    assert "SHARED MEMORY is empty" in store.note_for_task("shop.com")
    store.remember(
        {
            "kind": "pattern",
            "bug_class": "ssrf",
            "title": "t",
            "signature": "s",
            "origin": {"target": "a.com", "date": "2026-12-01"},
        }
    )
    note = store.note_for_task("b.com")
    assert "1 live bug patterns" in note and "1 not yet tested here" in note
    assert "campaign agent" in note
    assert "ssrf 1" in note


def test_memory_can_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BAZ_MEMORY", "off")
    assert store.note_for_task("x.com") == ""


# --- cold review ---------------------------------------------------------------------------


def test_parse_verdict_and_combine() -> None:
    parsed = review.parse_verdict(
        'Sure: {"verdict": "REVISE", "severity": "Medium", "reasons": ["no control"], '
        '"missing": ["a control request"]}'
    )
    assert parsed == {
        "verdict": "revise",
        "severity": "medium",
        "reasons": ["no control"],
        "missing": ["a control request"],
    }
    with pytest.raises(ValueError, match="unknown verdict"):
        review.parse_verdict('{"verdict": "maybe"}')
    assert review.combine([{"verdict": "accept"}, {"verdict": "accept"}]) == "accepted"
    assert review.combine([{"verdict": "reject"}, {"verdict": "reject"}]) == "rejected"
    assert review.combine([{"verdict": "accept"}, {"verdict": "reject"}]) == "needs_work"
    assert review.combine([{"error": "x"}, {"error": "y"}]) == "unreviewed"


def test_review_input_shares_only_the_finding() -> None:
    text = review.review_input(
        {
            "title": "IDOR",
            "description": "d",
            "agent_name": "XSS Agent",
            "evidence_steps": [
                {"title": "attack", "ok": True, "control": False, "request": "GET /x"}
            ],
        },
        policy="Self-XSS is out of scope.",
    )
    assert '"title": "IDOR"' in text
    assert "XSS Agent" not in text
    assert "GET /x" in text
    assert "Self-XSS is out of scope." in text


@pytest.mark.asyncio
async def test_review_report_stamps_the_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    previous = get_global_report_state()
    state = ReportState(run_name="review-run")
    set_global_report_state(state)
    try:
        report_id = state.add_vulnerability_report(title="Open redirect", severity="medium")
        seen: list[str] = []

        async def fake(name: str, prompt: str, _user_msg: str) -> dict[str, Any]:
            seen.append(prompt)
            verdict = "reject" if name == "skeptic" else "revise"
            return {
                "reviewer": name,
                "verdict": verdict,
                "severity": "low",
                "reasons": ["r"],
                "missing": ["m"],
            }

        monkeypatch.setattr(review, "_one_review", fake)
        monkeypatch.setenv("BAZ_REVIEW", "on")
        result = await review.review_report(report_id, {})
        assert result is not None
        assert result["status"] == "needs_work"
        assert len(seen) == 2 and seen[0] != seen[1]
        report = state.vulnerability_reports[-1]
        assert report["review_status"] == "needs_work"
        assert "Cold Review" not in _review_text({})
        assert "skeptic: reject" in _review_text(report)

        monkeypatch.setenv("BAZ_REVIEW", "off")
        assert await review.review_report(report_id, {}) is None
    finally:
        set_global_report_state(previous)
