"""login_session: the saved-login vault agents reuse instead of logging in again."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from baz.tools.accounts import sessions


if TYPE_CHECKING:
    from pathlib import Path


async def _call(args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    tool = sessions.login_session
    ctx = ToolContext(
        context=context, tool_name=tool.name, tool_call_id="t1", tool_arguments=json.dumps(args)
    )
    result: dict[str, Any] = json.loads(await tool.on_invoke_tool(ctx, json.dumps(args)))
    return result


def test_site_root() -> None:
    assert sessions.site_root("app.eu.example.com") == "example.com"
    assert sessions.site_root("example.com") == "example.com"
    assert sessions.site_root("shop.example.co.uk") == "example.co.uk"
    assert sessions.site_root("api.example.io") == "example.io"
    assert sessions.site_root("127.0.0.1") == "127.0.0.1"


def test_cookie_header_respects_host_only_cookies() -> None:
    cookies = [
        {"name": "sid", "value": "1", "domain": "app.example.com"},  # host-only
        {"name": "sso", "value": "2", "domain": ".example.com"},  # domain cookie
        {"name": "other", "value": "3", "domain": "admin.example.com"},
    ]
    assert sessions.cookie_header(cookies, "app.example.com") == "sid=1; sso=2"
    assert sessions.cookie_header(cookies, "api.example.com") == "sso=2"


def test_cookie_filter_and_cleaning() -> None:
    assert sessions._cookie_belongs(".example.com", "example.com")
    assert sessions._cookie_belongs("app.example.com", "example.com")
    assert not sessions._cookie_belongs("example.com.evil.net", "example.com")
    assert not sessions._cookie_belongs("notexample.com", "example.com")
    cleaned = sessions._clean_cookie(
        {
            "name": "a",
            "value": "b",
            "domain": "x.com",
            "expires": -1,
            "sameSite": "bogus",
            "size": 3,
            "session": True,
        }
    )
    assert cleaned == {"name": "a", "value": "b", "domain": "x.com"}


def test_vault_sits_beside_the_accounts_file(tmp_path: Path) -> None:
    assert sessions.sessions_path({"program": {"dir": str(tmp_path)}}) == tmp_path / "sessions.json"
    path = sessions.sessions_path({"scan_targets": ["https://app.example.com/x"]})
    assert path.name == "app.example.com.sessions.json"


@pytest.mark.asyncio
async def test_use_mark_and_list_without_a_browser(tmp_path: Path) -> None:
    context = {"program": {"dir": str(tmp_path)}, "agent_id": "a1"}
    (tmp_path / "sessions.json").write_text(
        json.dumps(
            [
                {
                    "site": "app.example.com",
                    "email": "r+1@gmail.com",
                    "role": "attacker",
                    "context": "attacker",
                    "status": "active",
                    "cookies": [{"name": "sid", "value": "s3", "domain": "app.example.com"}],
                    "headers": {"Authorization": "Bearer t0k"},
                    "saved_at": "2026-12-11T10:00:00+00:00",
                }
            ]
        )
    )
    used = await _call(
        {"action": "use", "site": "https://app.example.com/home", "email_address": "R+1@gmail.com"},
        context,
    )
    assert used["cookie_header"] == "sid=s3"
    assert used["headers"] == {"Authorization": "Bearer t0k"}
    assert used["session"]["context"] == "attacker"
    assert "No browser" in used["browser"]

    missing = await _call(
        {"action": "use", "site": "app.example.com", "email_address": "nobody@x.com"}, context
    )
    assert "Log in once" in missing["error"]

    marked = await _call(
        {
            "action": "mark",
            "site": "app.example.com",
            "email_address": "r+1@gmail.com",
            "status": "locked",
            "notes": "too many attempts, cooldown until 12:30 UTC",
        },
        context,
    )
    assert marked["status"] == "locked"
    refused = await _call(
        {"action": "use", "site": "app.example.com", "email_address": "r+1@gmail.com"}, context
    )
    assert "locked" in refused["error"] and "cooldown" in refused["error"]

    listed = await _call({"action": "list", "site": "app.example.com"}, context)
    assert listed["sessions"][0]["status"] == "locked"
    assert "value" not in json.dumps(listed["sessions"])  # no cookie values in a listing

    bad = await _call(
        {"action": "mark", "site": "app.example.com", "email_address": "a@b.c", "status": "x"},
        context,
    )
    assert "status must be" in bad["error"]


@pytest.mark.asyncio
async def test_save_needs_a_browser(tmp_path: Path) -> None:
    context = {"program": {"dir": str(tmp_path)}, "agent_id": "a1"}
    out = await _call(
        {"action": "save", "site": "app.example.com", "email_address": "r@gmail.com"}, context
    )
    assert "sandbox browser" in out["error"]


def test_cdp_url_must_be_loopback() -> None:
    with pytest.raises(ValueError, match="loopback"):
        sessions._Browser("http://10.0.0.5:9222")
