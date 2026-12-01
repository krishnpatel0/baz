"""Context eviction and session history rewrites.

Pins the 2026-12-01 audit fixes (C1-C3):

- a history rewrite commits in one SQLite transaction — the old
  ``clear_session`` + per-item ``add_items`` could leave an agent with an empty
  or half-written history if interrupted;
- eviction does not clobber a turn appended while it was computing;
- a stand-in points at the real spill file, evicted text that existed nowhere
  else is saved first, and the age it reports is an age, not a position.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest

from baz.core import eviction
from baz.core.eviction import NOT_RETAINED_LINE, evict, retain_evicted_text
from baz.core.sessions import open_agent_session, replace_session_items
from baz.tools import output_store


if TYPE_CHECKING:
    from pathlib import Path


def _result(text: str, call: str) -> dict[str, Any]:
    return {"type": "function_call_output", "call_id": call, "output": text}


def _note(call: str) -> dict[str, Any]:
    return {"type": "function_call", "call_id": call, "name": "create_note", "arguments": "{}"}


def _big(tag: str) -> str:
    return "\n".join(f"{tag} line {i} " + "x" * 80 for i in range(400))


def test_replace_is_one_transaction(tmp_path: Path) -> None:
    session = open_agent_session("a1", tmp_path / "agents.db")

    async def scenario() -> list[Any]:
        await session.add_items([{"role": "user", "content": "keep me"}])
        bad = [{"role": "user", "content": "new"}, {"unserialisable": object()}]
        with pytest.raises(TypeError):
            await session.replace_all_items(bad)  # fails mid-insert
        return list(await session.get_items())

    items = asyncio.run(scenario())
    session.close()
    assert items == [{"role": "user", "content": "keep me"}]  # rolled back, not emptied


def test_rewrite_is_skipped_when_a_turn_arrived_meanwhile(tmp_path: Path) -> None:
    session = open_agent_session("a1", tmp_path / "agents.db")

    async def scenario() -> tuple[bool, int]:
        await session.add_items(
            [{"role": "user", "content": "1"}, {"role": "user", "content": "2"}]
        )
        changed = await replace_session_items(
            session, [{"role": "user", "content": "rewritten"}], expected_len=1
        )
        return changed, len(await session.get_items())

    changed, count = asyncio.run(scenario())
    session.close()
    assert not changed
    assert count == 2


def test_standin_points_at_the_spill_file_and_reports_age() -> None:
    spilled = _big("scan") + (
        "\n[... 9000 lines (900000 bytes) truncated — full output saved to "
        "/workspace/.tool-output/abc.txt in the sandbox; read it ...]"
    )
    items = [
        _result(spilled, "c1"),
        _note("n1"),
        *(_result(f"small {i}", f"c{i + 2}") for i in range(8)),
    ]
    out, plan = evict(items, keep_recent=4)
    assert plan.evicted == 1
    text = eviction._text_of(out[0])
    assert "full text: /workspace/.tool-output/abc.txt" in text
    assert "evicted 8 tool results ago" in text


def test_evicted_text_that_existed_nowhere_is_saved_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    written: dict[str, str] = {}

    async def writer(output_id: str, text: str) -> str:
        path = f"/workspace/.tool-output/{output_id}.txt"
        written[path] = text
        return path

    monkeypatch.setitem(output_store._spill, "writer", writer)
    original = [_result(_big("ffuf"), "c1"), *(_result(f"s{i}", f"c{i + 2}") for i in range(6))]
    rewritten, plan = evict(original, keep_recent=4)
    assert NOT_RETAINED_LINE in eviction._text_of(rewritten[0])

    kept = asyncio.run(retain_evicted_text(original, rewritten, plan.indices))
    standin = eviction._text_of(kept[0])
    assert NOT_RETAINED_LINE not in standin
    [path] = written
    assert f"full text: {path}" in standin
    assert written[path] == eviction._text_of(original[0])


def test_without_a_sandbox_the_standin_stays_honest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(output_store._spill, "writer", raising=False)
    original = [_result(_big("ffuf"), "c1"), *(_result(f"s{i}", f"c{i + 2}") for i in range(6))]
    rewritten, plan = evict(original, keep_recent=4)
    kept = asyncio.run(retain_evicted_text(original, rewritten, plan.indices))
    assert NOT_RETAINED_LINE in eviction._text_of(kept[0])
