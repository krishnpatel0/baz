"""bucket_hunt: generate names on the host, probe in the sandbox, keep what exists."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from baz.tools.recon import buckets


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


def _fake_exec(rows: list[dict[str, Any]]) -> Callable[..., Awaitable[str]]:
    async def run(command: str, *, timeout: float = 30.0) -> str:  # noqa: ARG001
        assert command.startswith("python3 -c")
        return "\n".join(json.dumps(r) for r in rows)

    return run


async def _call(**args: Any) -> dict[str, Any]:
    payload = json.dumps(args)
    ctx = ToolContext(
        context=None, tool_name="bucket_hunt", tool_call_id="t1", tool_arguments=payload
    )
    raw = await buckets.bucket_hunt.on_invoke_tool(ctx, payload)
    return cast("dict[str, Any]", json.loads(raw))


@pytest.mark.asyncio
async def test_keeps_existing_buckets_and_counts_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [
        {"i": 0, "status": 200, "body": "<ListBucketResult><Key>a</Key>"},
        {"i": 1, "status": 404, "body": "<Code>NoSuchBucket</Code>"},
        {"i": 2, "status": 403, "body": "<Code>AccessDenied</Code>"},
        {"i": 3, "status": 0, "body": "ConnectTimeout"},
    ]
    monkeypatch.setattr(buckets, "sandbox_exec", _fake_exec(rows))
    result = await _call(brand="acme.com", providers=["s3"], limit=10)
    assert result["probed"] == 10
    assert result["network_errors"] == 1
    assert result["states"] == {"public_list": 1, "not_found": 1, "access_denied": 1}
    first = result["buckets"][0]
    assert first["name"] == "acme"
    assert first["finding_candidate"] is True
    assert [b["state"] for b in result["buckets"]] == ["public_list", "access_denied"]


@pytest.mark.asyncio
async def test_no_sandbox_says_nothing_was_tested(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(buckets, "sandbox_exec", _fake_exec([]))
    result = await _call(brand="acme")
    assert "nothing was tested" in result["error"]


@pytest.mark.asyncio
async def test_rejects_unknown_provider() -> None:
    result = await _call(brand="acme", providers=["dropbox"])
    assert "providers" in result["error"]


def test_probe_script_compiles() -> None:
    compile(buckets._PROBE, "<probe>", "exec")
