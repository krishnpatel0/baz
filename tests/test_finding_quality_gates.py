"""Gates that keep a scan from ending shallow or filing what a triager rejects."""

from __future__ import annotations

import logging
import types

import pytest

from baz.agents.factory import _log_shell_command
from baz.core import activity, execution
from baz.core.agents import AgentCoordinator
from baz.recon import inventory
from baz.tools.agents_graph.tools import _health_problem
from baz.tools.reporting.tool import _do_create
from baz.tools.reporting.triage import triage_errors
from tests.test_reporting_fields import _CONFIRMED_KWARGS


# --- triage ---------------------------------------------------------------

_NASA_CSRF = {
    "title": "CSRF on www.nasa.gov Gravity Form contact form (no anti-CSRF token validation)",
    "description": "The contact form accepts POST submissions without validating its token.",
    "impact": "Any visitor to the attacker's page triggers a contact form submission.",
    "evidence": "POST / returned the confirmation message.",
    "counterevidence": "No session cookie is observed, so the action is unauthenticated anyway.",
    "cwe": "CWE-352",
}

_NASA_CORS = {
    "title": "CORS misconfiguration on www.nasa.gov WordPress REST API",
    "description": "The API reflects any Origin with Access-Control-Allow-Credentials: true.",
    "impact": "If the victim is authenticated to www.nasa.gov, the attacker can read wp-json.",
    "evidence": "ACAO reflected the evil origin.",
    "counterevidence": "",
    "cwe": "CWE-942",
}


def test_csrf_on_an_unauthenticated_form_is_refused() -> None:
    errors = triage_errors(**_NASA_CSRF)
    assert errors and "CSRF" in errors[0]


def test_cors_with_only_hypothetical_session_impact_is_refused() -> None:
    errors = triage_errors(**_NASA_CORS)
    assert errors and "CORS" in errors[0]


def test_override_files_a_demonstrated_finding() -> None:
    demonstrated = dict(_NASA_CORS, evidence="TRIAGE-OVERRIDE: read /users/me cross-origin.")
    assert triage_errors(**demonstrated) == []


def test_real_classes_pass_triage() -> None:
    idor = {
        "title": "IDOR on /api/orders/{id} exposes other customers' orders",
        "description": "Order ids are accepted without an ownership check.",
        "impact": "Any logged-in user reads every customer's address and phone.",
        "evidence": "User A read user B's order 1043.",
        "counterevidence": "Checked with two accounts.",
        "cwe": "CWE-639",
    }
    assert triage_errors(**idor) == []


@pytest.mark.parametrize(
    "title",
    ["Missing security headers on www.example.com", "Self-XSS in profile name", "Clickjacking"],
)
def test_out_of_scope_staples_are_refused(title: str) -> None:
    errors = triage_errors(
        title=title, description="", impact="", evidence="", counterevidence="", cwe=None
    )
    assert errors


def test_clickjacking_on_a_sensitive_action_passes() -> None:
    errors = triage_errors(
        title="Clickjacking on account settings lets an attacker delete the victim's account",
        description="The settings page can be framed.",
        impact="A framed click on 'delete account' deletes the victim's account.",
        evidence="",
        counterevidence="",
        cwe="CWE-1021",
    )
    assert errors == []


# --- evidence steps required ---------------------------------------------


@pytest.mark.asyncio
async def test_live_target_finding_without_evidence_steps_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BAZ_REQUIRE_EVIDENCE_STEPS", "on")
    result = await _do_create(**_CONFIRMED_KWARGS)
    assert result["success"] is False
    assert any("evidence_steps is required" in e for e in result["errors"])


# Depth-gate tests live in test_recon_pipeline.py (they need the surface inventory).


# --- shell commands are logged ----------------------------------------------


def test_shell_commands_reach_the_scan_log(caplog: pytest.LogCaptureFixture) -> None:
    ctx = types.SimpleNamespace(context={"agent_id": "abc123"})
    with caplog.at_level(logging.INFO, logger="baz.agents.factory"):
        _log_shell_command(ctx, {"cmd": "nmap -sV\n  example.com"})
    assert "exec_command agent=abc123: nmap -sV example.com" in caplog.text


# --- supervision ----------------------------------------------------------------


def test_health_problems_flag_agents_that_need_attention() -> None:
    assert "crashed" in _health_problem("crashed", None, "boom", {})
    assert "stalled" in _health_problem("waiting", "stalled", None, {})
    assert "failing" in _health_problem("running", None, None, {"failure_streak": 4})
    assert "no tool call" in _health_problem("running", None, None, {"idle_seconds": 1800})
    assert _health_problem("running", None, None, {"failure_streak": 0, "idle_seconds": 5}) == ""


def test_activity_tracks_failure_streaks_per_agent() -> None:
    activity.reset()
    for _ in range(3):
        failed, error = activity.looks_failed('{"success": false, "error": "bad"}')
        activity.record_tool("probe_hosts", agent_id="a1", failed=failed, error=error)
    assert activity.agent_health("a1")["failure_streak"] == 3
    activity.record_tool("probe_hosts", agent_id="a1")
    assert activity.agent_health("a1")["failure_streak"] == 0


@pytest.mark.asyncio
async def test_autopilot_resumes_a_root_that_still_owes_work() -> None:
    inventory.reset()
    activity.reset()
    coordinator = AgentCoordinator()
    coordinator.statuses["root"] = "waiting"
    context = {"parent_id": None, "scan_mode": "deep", "scan_targets": ["*.example.com"]}
    note = await execution._autopilot_note(coordinator, "root", context)
    assert note is not None
    assert note.startswith("[AUTOPILOT]")
    assert "Recon has not started" in note

    coordinator.statuses["root"] = "completed"
    assert await execution._autopilot_note(coordinator, "root", context) is None
    coordinator.statuses["root"] = "waiting"
    assert (
        await execution._autopilot_note(coordinator, "root", dict(context, parent_id="p")) is None
    )
