"""Gates that keep a scan from ending shallow or filing what a triager rejects."""

from __future__ import annotations

import logging
import types
from typing import Any

import pytest

from baz.agents.factory import _log_shell_command
from baz.core import activity
from baz.tools.finish import depth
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


# --- depth gate ------------------------------------------------------------

_DEEP_WEB = {"scan_mode": "deep", "scan_targets": ["*.example.com"]}


def _full_coverage() -> list[dict[str, Any]]:
    return [{"risk_area": words[0]} for words in depth.CORE_CLASSES.values()]


def _use_everything() -> None:
    for tool in (
        "tech_detect",
        "cve_queue",
        "browser_navigate",
        "search_disclosed_reports",
        "dork_search",
    ):
        activity.record_tool(tool)


def test_shallow_deep_scan_lists_every_gap() -> None:
    activity.reset()
    gaps = depth.depth_gaps(_DEEP_WEB, [{"risk_area": "XSS"}])
    text = " ".join(gaps)
    assert "sql_injection" in text and "xss" not in text.split(":")[1].split(",")[0]
    assert "tech_detect" in text
    assert "browser" in text
    assert "search_disclosed_reports" in text
    assert "dork_search" in text


def test_deep_enough_scan_has_no_gaps() -> None:
    activity.reset()
    _use_everything()
    assert depth.depth_gaps(_DEEP_WEB, _full_coverage()) == []


@pytest.mark.parametrize(
    "context",
    [
        {"scan_mode": "quick", "scan_targets": ["*.example.com"]},
        {"scan_mode": "deep", "scan_targets": ["/workspace/repo"]},
        {"scan_mode": "deep", "scan_targets": ["*.example.com"], "is_diff_scoped": True},
    ],
)
def test_gate_does_not_apply(context: dict[str, Any]) -> None:
    activity.reset()
    assert depth.depth_gaps(context, []) == []


def test_gate_refuses_twice_then_lets_the_scan_finish() -> None:
    activity.reset()
    assert depth.gate(_DEEP_WEB, []) is not None
    assert depth.gate(_DEEP_WEB, []) is not None
    assert depth.gate(_DEEP_WEB, []) is None


def test_gate_can_be_turned_off(monkeypatch: pytest.MonkeyPatch) -> None:
    activity.reset()
    monkeypatch.setenv("BAZ_FINISH_DEPTH_GATE", "off")
    assert depth.gate(_DEEP_WEB, []) is None


# --- shell commands are logged ----------------------------------------------


def test_shell_commands_reach_the_scan_log(caplog: pytest.LogCaptureFixture) -> None:
    ctx = types.SimpleNamespace(context={"agent_id": "abc123"})
    with caplog.at_level(logging.INFO, logger="baz.agents.factory"):
        _log_shell_command(ctx, {"cmd": "nmap -sV\n  example.com"})
    assert "exec_command agent=abc123: nmap -sV example.com" in caplog.text
