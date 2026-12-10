"""Human takeover: request lifecycle, input mapping, control-server auth and the agent tool."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from types import SimpleNamespace
from typing import Any

import pytest
from agents.tool_context import ToolContext

from baz.browser import takeover
from baz.tools.takeover import tool as takeover_tool


@pytest.fixture(autouse=True)
def _clean() -> Any:
    with takeover._lock:
        takeover._requests.clear()
    yield
    with takeover._lock:
        takeover._requests.clear()


def _create(**overrides: Any) -> takeover.TakeoverRequest:
    fields = {
        "scan_id": "scan-1",
        "agent_id": "a1",
        "agent_name": "Signup agent",
        "reason": "hCaptcha on signup",
        "task": "solve it",
        "page_url": "https://app.example.com/signup",
        "cdp_url": "http://127.0.0.1:1",
    }
    fields.update(overrides)
    return takeover.create(**fields)


@pytest.mark.asyncio
async def test_hand_back_from_another_thread_wakes_the_waiting_agent() -> None:
    calls: list[int] = []
    takeover.add_listener(lambda: calls.append(1))
    try:
        request = _create()
        assert takeover.current("scan-1") is request
        assert request.public()["agent"] == "Signup agent"

        await asyncio.to_thread(takeover.hand_back, request.id, "  code was 123456 ")
        assert request.event is not None
        await asyncio.wait_for(request.event.wait(), 2)

        assert request.status == "done"
        assert request.note == "code was 123456"
        assert takeover.current("scan-1") is None
        assert not takeover.hand_back(request.id), "a closed request cannot be handed back twice"
        assert len(calls) >= 2
    finally:
        takeover._listeners.clear()


@pytest.mark.asyncio
async def test_requests_queue_oldest_first_and_end_with_the_scan() -> None:
    first = _create(agent_id="a1")
    second = _create(agent_id="a2")
    other = _create(scan_id="scan-2")
    assert [r.id for r in takeover.pending("scan-1")] == [first.id, second.id]

    takeover.cancel_scan("scan-1")
    assert first.status == second.status == "cancelled"
    assert takeover.pending("scan-1") == []
    assert takeover.pending("scan-2") == [other]


def test_keys_become_cdp_key_events() -> None:
    enter = takeover._key_events({"key": "Enter"})
    assert enter[0]["type"] == "keyDown" and enter[0]["windowsVirtualKeyCode"] == 13
    assert enter[1]["type"] == "keyUp"
    letter = takeover._key_events({"key": "a"})
    assert letter[0]["text"] == "a"
    shortcut = takeover._key_events({"key": "a", "modifiers": 2})
    assert "text" not in shortcut[0], "Ctrl+A selects, it does not type"
    assert takeover._key_events({"key": "F13"}) == []


@pytest.mark.asyncio
async def test_control_server_needs_the_token_and_a_loopback_host() -> None:
    server = takeover._ensure_server()
    base = f"http://127.0.0.1:{server.server_port}"
    request = _create()

    def status(url: str, headers: dict[str, str] | None = None) -> int:
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {})) as r:  # noqa: S310
                return r.status
        except urllib.error.HTTPError as exc:
            return exc.code

    assert status(f"{base}/?id={request.id}") == 403
    assert status(f"{base}/?t=wrong&id={request.id}") == 403
    assert status(f"{base}/?t={takeover._TOKEN}&id={request.id}", {"Host": "evil.test"}) == 403
    assert status(f"{base}/?t={takeover._TOKEN}&id={request.id}") == 200

    body = json.dumps({"id": request.id, "note": "done"}).encode()
    post = urllib.request.Request(  # noqa: S310 - loopback test server
        f"{base}/done",
        data=body,
        headers={"X-Takeover-Token": takeover._TOKEN, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(post) as r:  # noqa: S310
        assert r.status == 200
    assert request.status == "done"
    assert request.note == "done"


def _ctx(**context: Any) -> Any:
    return ToolContext(
        context=context,
        tool_name="request_human_takeover",
        tool_call_id="call-1",
        tool_arguments="{}",
    )


@pytest.mark.asyncio
async def test_tool_refuses_without_an_operator() -> None:
    raw = await takeover_tool.request_human_takeover.on_invoke_tool(
        _ctx(interactive=False, agent_id="a1"), json.dumps({"reason": "captcha"})
    )
    result = json.loads(raw)
    assert result["success"] is False
    assert "No operator" in result["error"]


@pytest.mark.asyncio
async def test_tool_waits_for_the_operator_and_returns_the_note() -> None:
    stack = SimpleNamespace(cdp_url="http://127.0.0.1:1")

    class Runtime:
        async def ready(self) -> Any:
            return stack

        async def current_url(self, _agent: str) -> str:
            return "https://app.example.com/signup"

    ctx = _ctx(interactive=True, agent_id="a1", scan_id="scan-1", browser_runtime=Runtime())
    call = asyncio.create_task(
        takeover_tool.request_human_takeover.on_invoke_tool(
            ctx, json.dumps({"reason": "Turnstile on signup", "task": "solve and submit"})
        )
    )
    for _ in range(50):
        if takeover.current("scan-1"):
            break
        await asyncio.sleep(0.02)
    request = takeover.current("scan-1")
    assert request is not None
    assert request.page_url == "https://app.example.com/signup"
    assert request.task == "solve and submit"

    await asyncio.to_thread(takeover.hand_back, request.id, "account created")
    result = json.loads(await asyncio.wait_for(call, 2))
    assert result["success"] is True
    assert result["outcome"] == "handed_back"
    assert result["operator_note"] == "account created"
    assert "browser_snapshot" in result["next_step"]
