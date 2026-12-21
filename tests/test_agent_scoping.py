"""Baz agent scoping: per-role tools, condensed child context, note checkpoints."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from baz.agents import toolsets
from baz.agents.factory import build_baz_agent
from baz.core import hooks as hooks_mod
from baz.core.inputs import child_initial_input, condense_parent_history
from baz.tools.agents_graph.tools import _stack_skills
from baz.tools.reporting.guide import guide_text


if TYPE_CHECKING:
    import pytest


def _names(agent: Any) -> set[str]:
    return {t.name for t in agent.tools}


def test_root_keeps_everything() -> None:
    names = _names(build_baz_agent(name="r", is_root=True))
    assert {"create_agent", "browser_navigate", "list_mcps"} <= names
    # Bookkeeping tools were removed from the agent toolbox: leads live in notes.
    assert not {"save_threat_model", "record_surface", "coverage_matrix", "create_todo"} & names


def test_mcp_tools_kept_without_connections() -> None:
    """Connections can be added mid-run, so MCP tools never depend on them."""
    names = _names(build_baz_agent(name="c", skills=["mobile/android_apps"], is_root=False))
    assert "call_mcp" in names


def test_web_child_keeps_browser_and_proxy() -> None:
    names = _names(build_baz_agent(name="x", skills=["vulnerabilities/xss"], is_root=False))
    assert {"browser_navigate", "devtools", "list_requests"} <= names
    assert "amend_threat_model" not in names
    assert {"create_note", "list_notes"} <= names


def test_child_without_skills_keeps_browser() -> None:
    names = _names(build_baz_agent(name="x", skills=[], is_root=False))
    assert "browser_navigate" in names


def test_sqli_child_keeps_browser_and_proxy() -> None:
    # Bug-class testers keep the browser: SPAs, logged-in flows and hosts behind
    # bot management are only reachable through it.
    names = _names(build_baz_agent(name="x", skills=["sql_injection"], is_root=False))
    assert "browser_navigate" in names
    assert "list_requests" in names
    assert "create_dependency_report" not in names
    assert {"create_vulnerability_report", "reporting_guide"} <= names


def test_recon_child_can_file_but_skips_the_browser() -> None:
    # Recon finds real bugs (a live .env, an open admin panel): it files them itself.
    agent = build_baz_agent(
        name="x", skills=["asset_discovery", "subfinder", "httpx"], is_root=False
    )
    names = _names(agent)
    assert "create_vulnerability_report" in names
    assert "browser_navigate" not in names
    assert "create_note" in names


def test_dork_and_account_children() -> None:
    dork = _names(build_baz_agent(name="d", skills=["search_dorks"], is_root=False))
    assert "browser_navigate" in dork  # dork_search's browser fallback needs it
    account = _names(build_baz_agent(name="a", skills=["account_setup"], is_root=False))
    assert "create_vulnerability_report" not in account


def test_report_tools_are_slim_and_the_guide_is_full() -> None:
    agent = build_baz_agent(name="x", skills=["xss"], is_root=False)
    report = next(t for t in agent.tools if t.name == "create_vulnerability_report")
    assert len(report.description) < 1000
    assert "reporting_guide" in report.description
    assert "CVSS calibration" in guide_text("create_vulnerability_report")
    assert agent.tools[-1].name == "agent_finish"


def test_stack_skills_follow_the_task_for_testers_only() -> None:
    assert _stack_skills(["xss"], "og.com runs Next.js behind Cloudflare") == [
        "nextjs",
        "waf_bypass",
    ]
    assert _stack_skills(["asset_discovery"], "og.com runs Next.js") == []


def test_mobile_child_drops_browser_and_proxy() -> None:
    agent = build_baz_agent(name="x", skills=["mobile/android_apps"], is_root=False)
    names = _names(agent)
    assert "browser_navigate" not in names
    assert "list_requests" not in names
    assert "create_dependency_report" in names
    assert isinstance(agent.instructions, str)
    assert "<tool_scope>" in agent.instructions


def test_whitebox_child_keeps_dependency_reports() -> None:
    names = _names(
        build_baz_agent(name="x", skills=["sql_injection"], is_root=False, is_whitebox=True)
    )
    assert "create_dependency_report" in names


def test_role_tools_can_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BAZ_ROLE_TOOLS", "false")
    names = _names(build_baz_agent(name="x", skills=["mobile/android_apps"], is_root=False))
    assert "browser_navigate" in names
    assert toolsets.prompt_note({}) == ""


def _turn(i: int) -> list[dict[str, Any]]:
    return [
        {"role": "user", "content": f"step {i} " + "x" * 200},
        {"type": "function_call", "call_id": f"c{i}", "name": "exec", "arguments": "{}"},
        {"type": "function_call_output", "call_id": f"c{i}", "output": f"out {i}"},
    ]


def test_child_context_is_bounded_and_keeps_latest() -> None:
    history = [item for i in range(200) for item in _turn(i)]
    text = condense_parent_history(history, max_tokens=1_000)
    assert len(text) <= 4_200
    assert "step 199" in text
    assert "step 0 " not in text
    assert "omitted" in text


def _checkpoint(text: str) -> dict[str, Any]:
    body = f"<conversation-checkpoint>\n{text}\n</conversation-checkpoint>"
    return {"role": "user", "content": body}


def test_child_context_starts_from_latest_checkpoint() -> None:
    history = [
        *_turn(1),
        _checkpoint("OLD STATE"),
        *_turn(2),
        _checkpoint("NEW STATE"),
        *_turn(3),
    ]
    text = condense_parent_history(history, max_tokens=5_000)
    assert "NEW STATE" in text
    assert "OLD STATE" not in text
    assert "step 3" in text
    assert "step 2" not in text


def test_child_context_can_be_turned_off() -> None:
    message = child_initial_input(
        name="c", child_id="c1", parent_id="p", task="T", parent_history=_turn(1)
    )
    assert "Inherited context" in message[0]["content"]
    assert condense_parent_history(_turn(1), max_tokens=0) == ""


def _hooks_ctx(turn: int, last: int | None = None) -> Any:
    """A stand-in for the run context wrapper: only ``.context`` is read."""
    ctx: dict[str, Any] = {hooks_mod.LLM_TURN_KEY: turn}
    if last is not None:
        ctx[hooks_mod._LAST_NOTE_TURN_KEY] = last
    return SimpleNamespace(context=ctx)


def test_note_nudge_fires_after_interval() -> None:
    hooks = hooks_mod.ReportUsageHooks(model="m")
    items: list[Any] = []
    hooks._maybe_nudge_notes(_hooks_ctx(10), items)
    assert items == []
    hooks._maybe_nudge_notes(_hooks_ctx(40), items)
    assert len(items) == 1
    assert "NOTE CHECKPOINT" in items[0]["content"]


def test_note_nudge_skipped_after_recent_note() -> None:
    hooks = hooks_mod.ReportUsageHooks(model="m")
    items: list[Any] = []
    hooks._maybe_nudge_notes(_hooks_ctx(60, last=30), items)
    assert items == []
